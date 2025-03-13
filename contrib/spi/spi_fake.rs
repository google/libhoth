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
use std::{borrow::Cow, iter};

#[derive(Debug, Eq, PartialEq)]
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

pub struct FakeSpiHost<'a, TError> {
    pub log: Vec<FakeSpiTransfer>,
    response_programs: Vec<ResponseProgram<'a, TError>>,
}
impl<'a, TError> FakeSpiHost<'a, TError> {
    pub fn new() -> Self {
        Self {
            log: vec![],
            response_programs: vec![],
        }
    }

    /// Adds a programmed response to the fake device. If the SPI request
    /// matches `prefix`, then `response` will be received after `prefix.len()`
    /// zeroes.
    pub fn preprogram_data_response(&mut self, prefix: Cow<'a, [u8]>, response: Cow<'a, [u8]>) {
        self.response_programs.push(ResponseProgram {
            prefix,
            response: Response::Data(response),
        })
    }
    /// Adds a programmed error response to the fake device. If the SPI request
    /// matches `prefix`, then the supplied error will be returned.
    pub fn preprogram_error_response(&mut self, prefix: Cow<'a, [u8]>, err: TError) {
        self.response_programs.push(ResponseProgram {
            prefix,
            response: Response::Error(err),
        })
    }
}
impl<TError> Default for FakeSpiHost<'_, TError> {
    fn default() -> Self {
        Self::new()
    }
}
impl<TError> SpiHost for FakeSpiHost<'_, TError> {
    type Error = TError;

    fn transfer_req_resp(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), Self::Error> {
        let Some(response_index) = self
            .response_programs
            .iter()
            .position(|resp| req.starts_with(&resp.prefix))
        else {
            panic!("Unexpected SPI transaction: {:x?}", req)
        };
        let program = self.response_programs.remove(response_index);
        match program.response {
            Response::Data(data) => {
                let skipped_resp_bytes = req.len() - program.prefix.len();
                if data.len() != resp.len() + skipped_resp_bytes {
                    panic!("Expected transaction with prefix {:x?} to return {} bytes, but a response of len {} was requested ({} bytes skipped)", program.prefix, data.len(), resp.len(), skipped_resp_bytes)
                }
                resp.copy_from_slice(&data[skipped_resp_bytes..]);
                let mut tx = vec![];
                tx.extend_from_slice(req);
                tx.extend(iter::repeat(0x00).take(resp.len()));

                let mut rx = vec![0; program.prefix.len()];
                rx.extend_from_slice(&data);
                self.log.push(FakeSpiTransfer { tx, rx });
                Ok(())
            }
            Response::Error(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod test {
    use std::convert::Infallible;

    use mutask_spi::SpiHost;

    use crate::{FakeSpiHost, FakeSpiTransfer};

    #[test]
    #[should_panic(expected = "Unexpected SPI transaction")]
    fn test_no_expectations() {
        let mut spi = FakeSpiHost::<Infallible>::new();
        let mut resp = [0x55; 4];
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }

    #[test]
    #[should_panic(expected = "Unexpected SPI transaction")]
    fn test_no_matching_expectations() {
        let mut spi = FakeSpiHost::<Infallible>::new();
        let mut resp = [0x55; 4];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }

    #[test]
    fn test_matching_expectations_exact_req_len() {
        let mut spi = FakeSpiHost::<Infallible>::new();
        let mut resp = [0x55; 7];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
        assert_eq!(b"goodbye", &resp);

        let mut resp = [0x55; 6];
        spi.transfer_req_resp(b"hola", &mut resp).unwrap();
        assert_eq!("adiós".as_bytes(), &resp);

        assert_eq!(
            spi.log,
            vec![
                FakeSpiTransfer {
                    tx: b"hi\0\0\0\0\0\0\0".into(),
                    rx: b"\0\0goodbye".into(),
                },
                FakeSpiTransfer {
                    tx: b"hola\0\0\0\0\0\0".into(),
                    rx: "\0\0\0\0adiós".as_bytes().into(),
                }
            ]
        )
    }

    #[test]
    fn test_matching_expectations_nonexact_req_len() {
        let mut spi = FakeSpiHost::<Infallible>::new();
        let mut resp = [0x55; 6];
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi!", &mut resp).unwrap();
        assert_eq!(b"oodbye", &resp);
        assert_eq!(
            spi.log,
            vec![FakeSpiTransfer {
                tx: b"hi!\0\0\0\0\0\0".into(),
                rx: b"\0\0goodbye".into(),
            }]
        )
    }

    #[test]
    fn test_matching_expectations_error() {
        let mut spi = FakeSpiHost::<&str>::new();
        let mut resp = [0x55; 6];
        spi.preprogram_error_response(b"hi".into(), "some_error");
        assert_eq!(spi.transfer_req_resp(b"hi!", &mut resp), Err("some_error"));
    }

    #[test]
    #[should_panic(
        expected = "Expected transaction with prefix [68, 69] to return 7 bytes, but a response of len 6 was requested"
    )]
    fn test_wrong_response_size() {
        let mut spi = FakeSpiHost::<Infallible>::new();
        let mut resp = [0x55; 6];
        spi.preprogram_data_response(b"hola".into(), "adiós".as_bytes().into());
        spi.preprogram_data_response(b"hi".into(), "goodbye".as_bytes().into());
        spi.transfer_req_resp(b"hi", &mut resp).unwrap();
    }
}
