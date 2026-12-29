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

//! Golden tests for the `inspect` report.
//!
//! Each test builds a record through the public builder API, renders it, and
//! compares the whole report to a committed `.golden` file. Comparing the full
//! text (rather than searching it for tag names) also covers byte offsets, word
//! counts, padding and the shape of the tree.
//!
//! To update the golden files after an intended change:
//!
//! ```text
//! UPDATE_GOLDEN=1 bazel run //tools/tlvtool/tests:inspect_test
//! ```

use openprot_golden::assert_eq_golden;
use tlvtool::Algorithm;
use tlvtool::HybridMaterial;
use tlvtool::RecordBuilder;
use tlvtool::SignedRecordBuilder;
use tlvtool::inspect_file;

/// Fixed secrets for the signed golden; any valid scalar and seed would do.
const EC_PRIVATE_SCALAR: [u8; 32] = [0x2a; 32];
const MLDSA_SEED: [u8; 32] = [0x5c; 32];

/// An unsigned v1 record with both a P-256 and an ML-DSA-44 fingerprint.
fn v1_unsigned() -> Vec<u8> {
    let mut p256_fp = [0u8; 32];
    let mut mldsa_fp = [0u8; 32];
    for i in 0..32 {
        p256_fp[i] = i as u8 + 1;
        mldsa_fp[i] = i as u8 + 0x21;
    }

    RecordBuilder::new()
        .version(1)
        .image_vendor("GOOGLE")
        .image_family("FAMILYV1")
        .legacy_image_family(1)
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            p256_fp,
        )
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::Mldsa,
            mldsa_fp,
        )
        .add_image_digest([0xaa; 32])
        .build_unsigned()
        .expect("failed to build the v1 record")
        .to_bytes()
}

/// An unsigned v2 record carrying a single fingerprint and an image digest.
fn v2_unsigned() -> tlvtool::UnsignedRecord {
    RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("FAMILYV1")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            [0x50; 32],
        )
        .add_image_digest([0x77; 32])
        .build_unsigned()
        .expect("failed to build the v2 record")
}

#[test]
fn test_inspect_krr_v1_unsigned() {
    let report = inspect_file(&v1_unsigned()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v1_unsigned.golden");
}

#[test]
fn test_inspect_krr_v2_unsigned() {
    let report = inspect_file(v2_unsigned().as_bytes()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v2_unsigned.golden");
}

#[test]
fn test_inspect_krr_v2_signed_hybrid() {
    let unsigned = v2_unsigned();
    let material = tlvtool_test_signer::sign(&EC_PRIVATE_SCALAR, &MLDSA_SEED, unsigned.as_bytes());

    let signed = SignedRecordBuilder::new(unsigned)
        .add_hybrid_signature(
            crypto_rust_proto::KeyDomain::Rotr,
            &HybridMaterial {
                ec_public_key: material.ec_public_key.as_slice(),
                mldsa_public_key: material.mldsa_public_key.as_slice(),
                ec_signature: material.ec_signature.as_slice(),
                mldsa_signature: material.mldsa_signature.as_slice(),
            },
        )
        .expect("failed to attach the hybrid signature")
        .verify()
        .expect("the golden record's signatures must verify")
        .build()
        .expect("failed to build the signed record");

    let report = inspect_file(signed.as_bytes()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v2_signed_hybrid.golden");
}
