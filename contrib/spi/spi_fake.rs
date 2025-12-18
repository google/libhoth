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

use mutask_spi::SpiHost;
use mutask_spi::SpiOpts;
use mutask_types::error::ErrorCode;
use std::borrow::Cow;
use std::cell::Cell;
use std::cell::Ref;
use std::cell::RefCell;
use std::ops::Deref;
use std::rc::Rc;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeSpiTransfer {
    pub tx: Vec<u8>,
    pub rx: Vec<u8>,
}

pub struct ResponseProgram<'a, TError> {
    pub prefix: Cow<'a, [u8]>,
    pub response: Response<'a, TError>,
}

pub enum Response<'a, TError> {
    Data(Cow<'a, [u8]>),
    Error(TError),
}

#[derive(Clone)]
pub struct FakeSpiHost<'a> {
    log: Rc<RefCell<Vec<FakeSpiTransfer>>>,
    response_programs: Rc<RefCell<Vec<ResponseProgram<'a, ErrorCode>>>>,
    last_program: Cell<Option<usize>>,
}
impl<'a> FakeSpiHost<'a> {
    pub fn new() -> Self {
        Self {
            log: Rc::new(RefCell::new(vec![])),
            response_programs: Rc::new(RefCell::new(vec![])),
            last_program: None.into(),
        }
    }

    /// Adds a programmed response to the fake device. If the SPI request
    /// matches `prefix`, then `response` will be received after `prefix.len()`
    /// zeroes.
    pub fn preprogram_data_response(&self, prefix: Cow<'a, [u8]>, response: Cow<'a, [u8]>) {
        self.response_programs.borrow_mut().push(ResponseProgram {
            prefix,
            response: Response::Data(response),
        })
    }
    /// Adds a programmed error response to the fake device. If the SPI request
    /// matches `prefix`, then the supplied error will be returned.
    pub fn preprogram_error_response(&self, prefix: Cow<'a, [u8]>, err: ErrorCode) {
        self.response_programs.borrow_mut().push(ResponseProgram {
            prefix,
            response: Response::Error(err),
        })
    }
    pub fn log(&self) -> impl Deref<Target = [FakeSpiTransfer]> + use<'_> {
        Ref::map(self.log.borrow(), |log| log.as_slice())
    }
}
impl Default for FakeSpiHost<'_> {
    fn default() -> Self {
        Self::new()
    }
}
impl SpiHost for FakeSpiHost<'_> {
    fn write(&self, req: &[u8], _opts: &SpiOpts) -> Result<(), ErrorCode> {
        let response_programs = self.response_programs.borrow_mut();
        let Some(response_index) = response_programs
            .iter()
            .position(|resp| req.starts_with(&resp.prefix))
        else {
            panic!("Unexpected SPI transaction: {req:x?}")
        };

        self.last_program.set(Some(response_index));
        Ok(())
    }
    fn read(&self, resp: &mut [u8], _opts: &SpiOpts) -> Result<(), ErrorCode> {
        let Some(response_index) = self.last_program.get() else {
            panic!("Read but no prefix write!");
        };

        let program = self.response_programs.borrow_mut().remove(response_index);
        let req: &[u8] = &program.prefix;
        match program.response {
            Response::Data(data) => {
                let skipped_resp_bytes = req.len() - program.prefix.len();
                if data.len() != resp.len() + skipped_resp_bytes {
                    panic!(
                        "Expected transaction with prefix {:x?} to return {} bytes, but a response of len {} was requested ({} bytes skipped)",
                        program.prefix,
                        data.len(),
                        resp.len(),
                        skipped_resp_bytes
                    )
                }
                resp.copy_from_slice(&data[skipped_resp_bytes..]);
                let mut tx = vec![];
                tx.extend_from_slice(req);
                tx.extend(std::iter::repeat_n(0x00, resp.len()));

                let mut rx = vec![0; program.prefix.len()];
                rx.extend_from_slice(&data);
                self.log.borrow_mut().push(FakeSpiTransfer { tx, rx });
                Ok(())
            }
            Response::Error(err) => Err(err),
        }
    }

    fn transfer_req_resp(&self, req: &[u8], resp: &mut [u8]) -> Result<(), ErrorCode> {
        let mut response_programs = self.response_programs.borrow_mut();
        let Some(response_index) = response_programs
            .iter()
            .position(|resp| req.starts_with(&resp.prefix))
        else {
            panic!("Unexpected SPI transaction: {req:x?}")
        };
        let program = response_programs.remove(response_index);
        match program.response {
            Response::Data(data) => {
                let skipped_resp_bytes = req.len() - program.prefix.len();
                if data.len() != resp.len() + skipped_resp_bytes {
                    panic!(
                        "Expected transaction with prefix {:x?} to return {} bytes, but a response of len {} was requested ({} bytes skipped)",
                        program.prefix,
                        data.len(),
                        resp.len(),
                        skipped_resp_bytes
                    )
                }
                resp.copy_from_slice(&data[skipped_resp_bytes..]);
                let mut tx = vec![];
                tx.extend_from_slice(req);
                tx.extend(std::iter::repeat_n(0x00, resp.len()));

                let mut rx = vec![0; program.prefix.len()];
                rx.extend_from_slice(&data);
                self.log.borrow_mut().push(FakeSpiTransfer { tx, rx });
                Ok(())
            }
            Response::Error(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod test {
    use mutask_spi::SpiHost;
    use mutask_types::error;

    use crate::FakeSpiHost;
    use crate::FakeSpiTransfer;

    #[test]
    #[should_panic(expected = "Unexpected SPI transaction")]
    fn test_no_expectations() {
        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 4];
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }

    #[test]
    #[should_panic(expected = "Unexpected SPI transaction")]
    fn test_no_matching_expectations() {
        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 4];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }

    #[test]
    fn test_matching_expectations_exact_req_len() {
        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 7];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
        assert_eq!(b"goodbye", &resp);

        let mut resp = [0x55; 6];
        spi.transfer_req_resp(b"hola", &mut resp).unwrap();
        assert_eq!("adiós".as_bytes(), &resp);

        assert_eq!(
            *spi.log(),
            [
                FakeSpiTransfer {
                    tx: b"hi\0\0\0\0\0\0\0".into(),
                    rx: b"\0\0goodbye".into(),
                },
                FakeSpiTransfer {
                    tx: b"hola\0\0\0\0\0\0".into(),
                    rx: "\0\0\0\0adiós".as_bytes().into(),
                }
            ]
        );
    }

    #[test]
    fn test_matching_expectations_nonexact_req_len() {
        let spi = FakeSpiHost::new();
        let spi_clone = spi.clone();
        let mut resp = [0x55; 6];
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi!", &mut resp).unwrap();
        assert_eq!(b"oodbye", &resp);
        assert_eq!(
            *spi.log(),
            vec![FakeSpiTransfer {
                tx: b"hi!\0\0\0\0\0\0".into(),
                rx: b"\0\0goodbye".into(),
            }]
        );
        assert_eq!(*spi.log(), *spi_clone.log());
    }

    #[test]
    fn test_matching_expectations_error() {
        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 6];
        spi.preprogram_error_response(b"hi".into(), error::FLASH_GENERIC_BUSY);
        assert_eq!(
            spi.transfer_req_resp(b"hi!", &mut resp),
            Err(error::FLASH_GENERIC_BUSY)
        );
    }

    #[test]
    #[should_panic(
        expected = "Expected transaction with prefix [68, 69] to return 7 bytes, but a response of len 6 was requested"
    )]
    fn test_wrong_response_size() {
        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 6];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }
}
