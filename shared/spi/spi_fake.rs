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

use openprot_spi::SpiHost;
use openprot_spi::SpiHostExt;
use openprot_spi::SpiHostFullDuplex;
use openprot_spi::SpiOpts;
use openprot_error::ErrorCode;
use std::borrow::Cow;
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

#[derive(Clone, Debug, Eq, PartialEq)]
struct TxnState {
    last_write: Option<Vec<u8>>,
    drain_index: usize,
    active: bool,
    ready: bool,
}

impl TxnState {
    fn new() -> Self {
        Self {
            last_write: None,
            drain_index: 0,
            active: false,
            ready: true,
        }
    }
}

#[derive(Clone)]
pub struct FakeSpiHost<'a> {
    log: Rc<RefCell<Vec<FakeSpiTransfer>>>,
    response_programs: Rc<RefCell<Vec<ResponseProgram<'a, ErrorCode>>>>,
    tx_state: RefCell<TxnState>,
}

impl<'a> FakeSpiHost<'a> {
    pub fn new() -> Self {
        Self {
            log: Rc::new(RefCell::new(vec![])),
            response_programs: Rc::new(RefCell::new(vec![])),
            tx_state: TxnState::new().into(),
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
    type Error = ErrorCode;

    fn write(&self, req: &[u8], _opts: &SpiOpts) -> Result<(), ErrorCode> {
        self.tx_state.replace(TxnState {
            last_write: Some(req.into()),
            drain_index: 0,
            active: true,
            ready: false,
        });
        Ok(())
    }
    fn read(&self, resp: &mut [u8], _opts: &SpiOpts) -> Result<(), ErrorCode> {
        let mut tx_state = self.tx_state.borrow_mut();
        let Some(last_write) = tx_state.last_write.take() else {
            panic!("Read but no prefix write!");
        };

        let mut response_programs = self.response_programs.borrow_mut();
        let Some(response_index) = response_programs
            .iter()
            .position(|resp| last_write.starts_with(&resp.prefix))
        else {
            panic!("Unexpected SPI transaction: {last_write:?}")
        };

        let program = response_programs.remove(response_index);

        match program.response {
            Response::Data(data) => {
                let skipped_resp_bytes = last_write.len() - program.prefix.len();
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
                tx.extend_from_slice(&last_write);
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

impl SpiHostExt for FakeSpiHost<'_> {
    const MAX_CHUNK_LEN: usize = 64;

    fn prefetch(&self, _opts: &SpiOpts, len: usize) -> Result<(), ErrorCode> {
        assert!(len <= Self::MAX_CHUNK_LEN);

        let mut tx_state = self.tx_state.borrow_mut();

        if tx_state.last_write.is_none() {
            panic!("prefetch but no previous write!");
        }

        tx_state.active = true;
        tx_state.ready = false;
        Ok(())
    }

    fn drain_fifo<'a>(&self, mut resp: &'a mut [u8]) -> Result<&'a mut [u8], ErrorCode> {
        let mut tx_state = self.tx_state.borrow_mut();

        let last_write = tx_state
            .last_write
            .as_ref()
            .expect("drain_fifo but no ongoing transaction!")
            .clone();
        tx_state.ready = true;

        let mut response_programs = self.response_programs.borrow_mut();
        let Some(response_index) = response_programs
            .iter()
            .position(|resp| last_write.starts_with(&resp.prefix))
        else {
            panic!("Unexpected SPI transaction: {last_write:?}")
        };

        let program = response_programs.get_mut(response_index).unwrap();

        match &mut program.response {
            Response::Data(data) => {
                if tx_state.drain_index == 0 {
                    let skipped_resp_bytes = last_write.len() - program.prefix.len();
                    tx_state.drain_index += skipped_resp_bytes;
                }

                let chunk = &data[tx_state.drain_index..];

                if resp.len() >= chunk.len() {
                    resp = &mut resp[..chunk.len()];
                    resp.copy_from_slice(chunk);
                    let mut tx = vec![];
                    tx.extend_from_slice(&last_write);
                    tx.extend(std::iter::repeat_n(0x00, data.len()));

                    let mut rx = vec![0; program.prefix.len()];
                    rx.extend_from_slice(data);
                    self.log.borrow_mut().push(FakeSpiTransfer { tx, rx });
                    response_programs.remove(response_index);

                    *tx_state = TxnState::new();
                    return Ok(resp);
                }

                // Return just a piece
                resp.copy_from_slice(&chunk[..resp.len()]);
                tx_state.drain_index += resp.len();
                Ok(resp)
            }
            Response::Error(err) => Err(*err),
        }
    }

    fn is_active(&self) -> bool {
        self.tx_state.borrow().active
    }

    fn is_ready(&self) -> bool {
        self.tx_state.borrow().ready
    }
}

impl SpiHostFullDuplex for FakeSpiHost<'_> {
    fn read_write(&self, req: &[u8], resp: &mut [u8], _hold_cs: bool) -> Result<(), Self::Error> {
        let mut response_programs = self.response_programs.borrow_mut();
        let Some(response_index) = response_programs
            .iter()
            .position(|resp| req.starts_with(&resp.prefix))
        else {
            panic!("Could not find a transaction with prefix: {req:x?}");
        };

        let program = response_programs.remove(response_index);
        match program.response {
            Response::Data(data) => {
                resp.copy_from_slice(&data);

                let mut tx = vec![];
                tx.extend_from_slice(req);
                let mut rx = vec![];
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
    use openprot_spi::SpiHost;
    use openprot_spi::SpiHostExt;
    use openprot_spi::SpiHostFullDuplex;
    use openprot_error as error;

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
    fn test_matching_expectations_exact_req_len_prefetch() {
        let opts = openprot_spi::SpiOpts {
            width: openprot_spi::SpiTxnWidth::STANDARD,
            hold_cs: true,
        };

        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 7];
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());

        spi.write(b"hi", &opts).unwrap();
        spi.prefetch(&opts, resp.len()).unwrap();
        assert!(spi.is_active());
        assert!(!spi.is_ready());
        let resp = spi.drain_fifo(&mut resp).unwrap();
        assert_eq!(b"goodbye", &resp);
        assert!(!spi.is_active());
        assert!(spi.is_ready());

        assert_eq!(
            *spi.log(),
            [FakeSpiTransfer {
                tx: b"hi\0\0\0\0\0\0\0".into(),
                rx: b"\0\0goodbye".into(),
            }]
        );
    }

    #[test]
    fn test_matching_expectations_exact_req_len_multi_drain() {
        let opts = openprot_spi::SpiOpts {
            width: openprot_spi::SpiTxnWidth::STANDARD,
            hold_cs: true,
        };

        let spi = FakeSpiHost::new();
        let mut resp = [0x55; 7];
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());

        spi.write(b"hi", &opts).unwrap();

        spi.prefetch(&opts, resp.len()).unwrap();
        assert!(!spi.is_ready());
        assert!(spi.is_active());

        spi.drain_fifo(&mut resp[0..2]).unwrap();
        assert!(spi.is_ready());
        assert!(spi.is_active());
        spi.drain_fifo(&mut resp[2..4]).unwrap();
        assert!(spi.is_ready());
        assert!(spi.is_active());
        spi.drain_fifo(&mut resp[4..6]).unwrap();
        assert!(spi.is_ready());
        assert!(spi.is_active());

        spi.drain_fifo(&mut resp[6..]).unwrap();
        assert!(!spi.is_active());
        assert!(spi.is_ready());

        assert_eq!(b"goodbye", &resp);

        assert_eq!(
            *spi.log(),
            [FakeSpiTransfer {
                tx: b"hi\0\0\0\0\0\0\0".into(),
                rx: b"\0\0goodbye".into(),
            }]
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

    #[test]
    fn test_read_write_success() {
        let spi = FakeSpiHost::new();
        spi.preprogram_data_response(b"hi".into(), b"hello".into());
        let mut rx = [0; 5];
        spi.read_write(b"hi", &mut rx, false).unwrap();
        assert_eq!(b"hello", &rx);
    }

    #[test]
    fn test_read_write_multi_success() {
        let spi = FakeSpiHost::new();
        spi.preprogram_data_response(b"hi".into(), b"hello".into());
        spi.preprogram_data_response(b"bye".into(), b"world".into());
        let mut rx1 = [0; 5];
        let mut rx2 = [0; 5];
        spi.read_write(b"hi", &mut rx1, false).unwrap();
        spi.read_write(b"bye", &mut rx2, false).unwrap();
        assert_eq!(b"hello", &rx1);
        assert_eq!(b"world", &rx2);
    }

    #[test]
    fn test_read_write_error() {
        let spi = FakeSpiHost::new();
        spi.preprogram_error_response(b"hi".into(), error::FLASH_GENERIC_BUSY);
        let mut rx = [0; 5];
        assert_eq!(
            spi.read_write(b"hi", &mut rx, false),
            Err(error::FLASH_GENERIC_BUSY)
        );
    }

    #[test]
    #[should_panic(expected = "Could not find a transaction with prefix: [68, 69]")]
    fn test_read_write_panic_on_missing_program() {
        let spi = FakeSpiHost::new();
        let mut rx = [0; 5];
        spi.read_write(b"hi", &mut rx, false).unwrap();
    }

    #[test]
    #[should_panic(
        expected = "source slice length (5) does not match destination slice length (6)"
    )]
    fn test_read_write_wrong_response_size() {
        let spi = FakeSpiHost::new();
        spi.preprogram_data_response(b"hi".into(), b"hello".into());
        let mut rx = [0; 6];
        spi.read_write(b"hi", &mut rx, false).unwrap();
    }
}
