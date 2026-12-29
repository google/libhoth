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
    let signature: p256::ecdsa::Signature = signing_key
        .sign_prehash(&openprot_sha256_sw::sha256(message))
        .expect("P-256 prehash signing failed");

    let mut mldsa_public_key = [0u8; openprot_mldsa_sw::MLDSA44_PUBLIC_KEY_BYTES];
    let mut mldsa_signature = [0u8; openprot_mldsa_sw::MLDSA44_SIGNATURE_BYTES];
    openprot_mldsa_sw::mldsa44_pub_from_seed(mldsa_seed, &mut mldsa_public_key);
    openprot_mldsa_sw::mldsa44_sign_deterministic(mldsa_seed, message, &mut mldsa_signature);

    HybridTestSignature {
        ec_public_key: signing_key.verifying_key().to_sec1_bytes().into_vec(),
        mldsa_public_key: mldsa_public_key.to_vec(),
        ec_signature: signature.to_bytes().to_vec(),
        mldsa_signature: mldsa_signature.to_vec(),
    }
}
