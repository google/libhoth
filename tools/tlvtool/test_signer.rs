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

//! Deterministic hybrid P-256 + ML-DSA-44 signing, for tests only.
//!
//! `tlvtool` itself never signs: it attaches signatures produced offline by an
//! HSM. Its tests still need material that genuinely verifies, so this crate
//! mints some from caller-supplied secrets.
//!
//! It deliberately does not depend on `tlvtool`, so that both the in-crate unit
//! tests and the integration tests can use it without a dependency cycle.

/// A minted hybrid signature, in the encodings `tlvtool` accepts as input.
pub struct HybridTestSignature {
    /// Uncompressed SEC1 point, `0x04 || X || Y`.
    pub ec_public_key: Vec<u8>,
    /// Raw 1312-byte ML-DSA-44 public key.
    pub mldsa_public_key: Vec<u8>,
    /// Raw big-endian `r || s`.
    pub ec_signature: Vec<u8>,
    /// Raw 2420-byte ML-DSA-44 signature.
    pub mldsa_signature: Vec<u8>,
}

/// Signs `message` under the key pair derived from `ec_scalar` and `mldsa_seed`.
///
/// The ECDSA half signs `SHA2-256(message)`; the ML-DSA half signs `message`
/// itself in pure mode with an empty context. Both match what the RoT verifies.
///
/// # Panics
///
/// Panics if `ec_scalar` is not a valid P-256 private scalar.
pub fn sign(ec_scalar: &[u8; 32], mldsa_seed: &[u8; 32], message: &[u8]) -> HybridTestSignature {
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    let signing_key =
        p256::ecdsa::SigningKey::from_slice(ec_scalar).expect("not a valid P-256 private scalar");
    let (signature, _) = signing_key
        .sign_prehash(&openprot_sha256_sw::sha256(message))
        .expect("P-256 prehash signing failed");

    unsafe extern "C" {
        fn mldsa44_tiny_pub_from_seed(out_pk: *mut u8, seed: *const u8);
        fn mldsa44_tiny_sign_deterministic(
            out_sig: *mut u8,
            seed: *const u8,
            msg: *const u8,
            msg_len: usize,
        );
    }
    let mut mldsa_public_key = vec![0u8; 1312];
    let mut mldsa_signature = vec![0u8; 2420];
    // SAFETY: the output buffers are exactly the sizes embedpqc writes, and the
    // seed and message pointers address live slices for the duration of the call.
    unsafe {
        mldsa44_tiny_pub_from_seed(mldsa_public_key.as_mut_ptr(), mldsa_seed.as_ptr());
        mldsa44_tiny_sign_deterministic(
            mldsa_signature.as_mut_ptr(),
            mldsa_seed.as_ptr(),
            message.as_ptr(),
            message.len(),
        );
    }

    HybridTestSignature {
        ec_public_key: signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        mldsa_public_key,
        ec_signature: signature.to_bytes().to_vec(),
        mldsa_signature,
    }
}
