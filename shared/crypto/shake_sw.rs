// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![no_std]

use openprot_shake::Shake256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenprotShake256Context {
    pub _opaque: [u64; 30],
}

unsafe extern "C" {
    fn openprot_shake256_init(ctx: *mut OpenprotShake256Context);
    fn openprot_shake256_absorb(
        ctx: *mut OpenprotShake256Context,
        input: *const u8,
        input_len: usize,
    );
    fn openprot_shake256_squeeze(
        ctx: *mut OpenprotShake256Context,
        output: *mut u8,
        output_len: usize,
    );
    fn openprot_shake256_free(ctx: *mut OpenprotShake256Context);
}

pub struct SoftShake256 {
    ctx: OpenprotShake256Context,
}

impl SoftShake256 {
    pub fn new() -> Self {
        let mut ctx = OpenprotShake256Context { _opaque: [0; 30] };
        unsafe {
            openprot_shake256_init(&mut ctx);
        }
        Self { ctx }
    }
}

impl Default for SoftShake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256 for SoftShake256 {
    fn absorb(&mut self, data: &[u8]) {
        unsafe {
            openprot_shake256_absorb(&mut self.ctx, data.as_ptr(), data.len());
        }
    }

    fn squeeze(mut self, out: &mut [u8]) -> &mut [u8] {
        unsafe {
            openprot_shake256_squeeze(&mut self.ctx, out.as_mut_ptr(), out.len());
        }
        out
    }
}

impl Drop for SoftShake256 {
    fn drop(&mut self) {
        unsafe {
            openprot_shake256_free(&mut self.ctx);
        }
    }
}

/// Computes SHAKE256 on a complete input slice in a single call.
pub fn shake256<'a>(data: &[u8], out: &'a mut [u8]) -> &'a mut [u8] {
    let mut shake = SoftShake256::new();
    shake.absorb(data);
    shake.squeeze(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shake256_empty() {
        let shake = SoftShake256::new();
        let mut output = [0u8; 64];
        shake.squeeze(&mut output);

        let expected = [
            0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
            0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
            0x6e, 0xd5, 0x76, 0x2f, 0xd7, 0x5d, 0xc4, 0xdd, 0xd8, 0xc0, 0xf2, 0x00, 0xcb, 0x05,
            0x01, 0x9d, 0x67, 0xb5, 0x92, 0xf6, 0xfc, 0x82, 0x1c, 0x49, 0x47, 0x9a, 0xb4, 0x86,
            0x40, 0x29, 0x2e, 0xac, 0xb3, 0xb7, 0xc4, 0xbe,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn test_shake256_one_byte() {
        let mut shake = SoftShake256::new();
        shake.absorb(&[0x00]);
        let mut output = [0u8; 32];
        let res = shake.squeeze(&mut output);

        let expected = [
            0xb8, 0xd0, 0x1d, 0xf8, 0x55, 0xf7, 0x07, 0x58, 0x82, 0xc6, 0x36, 0xf6, 0xdd, 0xea,
            0xcf, 0x41, 0xe5, 0xde, 0x0b, 0xbf, 0x30, 0x04, 0x2e, 0xf0, 0xa8, 0x6e, 0x36, 0xf4,
            0xb8, 0x60, 0x0d, 0x54,
        ];
        assert_eq!(res, &expected[..]);
        assert_eq!(output, expected);
    }
}
