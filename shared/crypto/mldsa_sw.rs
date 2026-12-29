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

//! Minimal safe `no_std` ML-DSA-44 wrapper over `//third_party/embedpqc`.

#![no_std]

pub const MLDSA44_PRIVATE_SEED_BYTES: usize = 32;
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420;

unsafe extern "C" {
    fn mldsa44_tiny_pub_from_seed(out_encoded_public_key: *mut u8, private_key_seed: *const u8);
    fn mldsa44_tiny_sign_deterministic(
        out_encoded_signature: *mut u8,
        private_key_seed: *const u8,
        msg: *const u8,
        msg_len: usize,
    );
    fn mldsa44_tiny_verify(
        encoded_public_key: *const u8,
        encoded_signature: *const u8,
        msg: *const u8,
        msg_len: usize,
    ) -> core::ffi::c_int;
}

/// Derives an encoded 1312-byte ML-DSA-44 public key (`pkEncode`) from a 32-byte seed.
pub fn mldsa44_pub_from_seed(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    out_public_key: &mut [u8; MLDSA44_PUBLIC_KEY_BYTES],
) {
    // SAFETY: `out_public_key` (1312 bytes) and `seed` (32 bytes) are valid, non-overlapping
    // buffers matching the C contract of `mldsa44_tiny_pub_from_seed`.
    unsafe {
        mldsa44_tiny_pub_from_seed(out_public_key.as_mut_ptr(), seed.as_ptr());
    }
}

/// Deterministically signs `message` (pure mode, empty context) using the 32-byte `seed`,
/// writing the 2420-byte encoded signature (`sigEncode`) into `out_signature`.
pub fn mldsa44_sign_deterministic(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    message: &[u8],
    out_signature: &mut [u8; MLDSA44_SIGNATURE_BYTES],
) {
    // SAFETY: `out_signature` (2420 bytes) and `seed` (32 bytes) are valid buffers, and
    // `message.as_ptr()` is valid for `message.len()` bytes. When `message.len() == 0`,
    // `keccak_absorb` in `third_party/embedpqc/keccak.c` does not dereference `in`.
    unsafe {
        mldsa44_tiny_sign_deterministic(
            out_signature.as_mut_ptr(),
            seed.as_ptr(),
            message.as_ptr(),
            message.len(),
        );
    }
}

/// Verifies an encoded 2420-byte ML-DSA-44 `signature` over `message` (pure mode, empty context)
/// against an encoded 1312-byte `public_key`.
#[must_use]
pub fn mldsa44_verify(
    public_key: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
    signature: &[u8; MLDSA44_SIGNATURE_BYTES],
    message: &[u8],
) -> bool {
    // SAFETY: `public_key` (1312 bytes) and `signature` (2420 bytes) are valid buffers, and
    // `message.as_ptr()` is valid for `message.len()` bytes. When `message.len() == 0`,
    // `keccak_absorb` in `third_party/embedpqc/keccak.c` does not dereference `in`.
    unsafe {
        mldsa44_tiny_verify(
            public_key.as_ptr(),
            signature.as_ptr(),
            message.as_ptr(),
            message.len(),
        ) == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; MLDSA44_PRIVATE_SEED_BYTES] = [0x2a; MLDSA44_PRIVATE_SEED_BYTES];
    const MSG: &[u8] = b"Hello world";

    #[test]
    fn test_mldsa44_sign_and_verify() {
        let mut pub_key = [0u8; MLDSA44_PUBLIC_KEY_BYTES];
        mldsa44_pub_from_seed(&SEED, &mut pub_key);

        let mut sig = [0u8; MLDSA44_SIGNATURE_BYTES];
        mldsa44_sign_deterministic(&SEED, MSG, &mut sig);
        assert!(mldsa44_verify(&pub_key, &sig, MSG));

        // Empty message round-trip (exercises zero-length slice FFI boundary).
        let mut empty_sig = [0u8; MLDSA44_SIGNATURE_BYTES];
        mldsa44_sign_deterministic(&SEED, &[], &mut empty_sig);
        assert!(mldsa44_verify(&pub_key, &empty_sig, &[]));
        assert!(!mldsa44_verify(&pub_key, &empty_sig, MSG));

        // Boundary mutations on public key, signature, and message must fail verification.
        for idx in [0, MLDSA44_PUBLIC_KEY_BYTES - 1] {
            let mut bad_pk = pub_key;
            bad_pk[idx] ^= 0x01;
            assert!(!mldsa44_verify(&bad_pk, &sig, MSG));
        }
        for idx in [0, MLDSA44_SIGNATURE_BYTES - 1] {
            let mut bad_sig = sig;
            bad_sig[idx] ^= 0x01;
            assert!(!mldsa44_verify(&pub_key, &bad_sig, MSG));
        }
        for idx in [0, MSG.len() - 1] {
            let mut bad_msg = [0u8; MSG.len()];
            bad_msg.copy_from_slice(MSG);
            bad_msg[idx] ^= 0x01;
            assert!(!mldsa44_verify(&pub_key, &sig, &bad_msg));
        }

        // Different seed produces a distinct key and non-verifying signature.
        let mut other_seed = SEED;
        other_seed[0] ^= 0x01;
        let mut other_pk = [0u8; MLDSA44_PUBLIC_KEY_BYTES];
        mldsa44_pub_from_seed(&other_seed, &mut other_pk);
        assert_ne!(other_pk, pub_key);

        let mut other_sig = [0u8; MLDSA44_SIGNATURE_BYTES];
        mldsa44_sign_deterministic(&other_seed, MSG, &mut other_sig);
        assert!(!mldsa44_verify(&pub_key, &other_sig, MSG));
    }
}
