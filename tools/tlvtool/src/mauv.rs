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

//! Minimum acceptable update version (MAUV) record compilation.

use crate::record::RecordKind;
use crate::record::Unsigned;
use alloc::format;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use openprot_tlv::TlvHeader;
use serde::Deserialize;
use serde::Serialize;
use std::path::Path;
use zerocopy::IntoBytes;

/// Largest signed MAUV record the device mailbox accepts.
pub const MAX_MAUV_SIGNED_RECORD_SIZE_BYTES: usize = 6144;

/// The MAUV record: a `MAUV` descriptor, signed as an `FWSD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mauv;

impl RecordKind for Mauv {
    type Descriptor = proto::mauv::Descriptor;
    type SignedDescriptor = proto::mauv::SignedDescriptor;
    // The record is not stored on the device, so the only bound on the
    // unsigned descriptor is that it fits in the signed one.
    const MAX_UNSIGNED_BYTES: usize = MAX_MAUV_SIGNED_RECORD_SIZE_BYTES - size_of::<TlvHeader>();
    const MAX_SIGNED_BYTES: usize = MAX_MAUV_SIGNED_RECORD_SIZE_BYTES;
}

/// A validated unsigned MAUV record wire image (`MAUV`).
pub type UnsignedMauvRecord = Unsigned<Mauv>;

/// JSON configuration for `mauv build`.
///
/// Unknown keys are rejected: a misspelled key would otherwise be silently
/// ignored, and the floor a MAUV record sets is permanent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MauvBuildConfig {
    /// The new minimum acceptable BL0 `security_version`. Required.
    pub min_security_version_bl0: u32,
}

/// Fluent builder for an unsigned MAUV record.
#[derive(Debug, Clone)]
pub struct MauvRecordBuilder {
    min_security_version_bl0: u32,
}

impl Default for MauvRecordBuilder {
    fn default() -> Self {
        Self {
            // Deliberately invalid: the floor has no sensible default and
            // `build_unsigned` rejects 0 until the caller sets one.
            min_security_version_bl0: 0,
        }
    }
}

impl MauvRecordBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_config(config: &MauvBuildConfig) -> Self {
        Self::new().min_security_version_bl0(config.min_security_version_bl0)
    }

    pub fn from_json(json_str: &str) -> Result<Self> {
        let config: MauvBuildConfig =
            serde_json::from_str(json_str).context("Failed to parse JSON config")?;
        Ok(Self::from_config(&config))
    }

    pub fn from_json_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let content = std::fs::read_to_string(p)
            .with_context(|| format!("Failed to read {}", p.display()))?;
        Self::from_json(&content)
    }

    pub fn min_security_version_bl0(mut self, version: u32) -> Self {
        self.min_security_version_bl0 = version;
        self
    }

    pub fn build_unsigned(self) -> Result<UnsignedMauvRecord> {
        ensure!(
            self.min_security_version_bl0 != 0,
            "min_security_version_bl0 must be > 0 (every image already satisfies a floor of 0)"
        );

        let desc = protobuf::proto!(mauv_rust_proto::Descriptor {
            min_security_version_bl0: self.min_security_version_bl0,
        });

        let tlv_words = openprot_tlv_proto_conv::message_to_tlv(
            &mauv_rust_proto::__unstable::SHARED_OPENPROT_PROTO_MAUV_DESCRIPTOR_INFO,
            &desc,
        )
        .context("Failed to convert protobuf record to TLV wire format")?;

        UnsignedMauvRecord::from_bytes(tlv_words.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Algorithm;
    use crate::inspect::inspect_file;
    use crate::krr::KrrRecordBuilder;
    use openprot_tlv::TlvData;

    /// The complete 12-byte wire image for N = 7.
    const GOLDEN_N7: [u8; 12] = [
        b'M', b'A', b'U', b'V', // tag
        0x01, 0x00, // word_len: 1 word = 4 payload bytes
        0x00, // reserved
        0x00, // flags (no padding)
        0x07, 0x00, 0x00, 0x00, // min_security_version_bl0 = 7 (little-endian)
    ];

    /// Parses `bytes` as TLV and returns the `MAUV` descriptor's fixed fields.
    fn descriptor(bytes: &[u8]) -> proto::mauv::Descriptor {
        *TlvData::overlay_bytes(bytes)
            .expect("Invalid alignment")
            .iter::<proto::mauv::Descriptor>()
            .next()
            .expect("No MAUV descriptor")
            .data
    }

    fn assert_err_contains<T: core::fmt::Debug>(result: Result<T>, needle: &str) {
        let err = format!("{:#}", result.expect_err("expected an error"));
        assert!(err.contains(needle), "'{needle}' not in: {err}");
    }

    #[test]
    fn test_build_matches_golden_bytes() {
        let unsigned = MauvRecordBuilder::new()
            .min_security_version_bl0(7)
            .build_unsigned()
            .unwrap();
        assert_eq!(unsigned.as_bytes(), GOLDEN_N7);
    }

    #[test]
    fn test_fluent_build_round_trips() {
        let unsigned = MauvRecordBuilder::new()
            .min_security_version_bl0(0x1234_5678)
            .build_unsigned()
            .unwrap();

        let desc = descriptor(unsigned.as_bytes());
        assert_eq!(desc.min_security_version_bl0, 0x1234_5678);

        let report = inspect_file(unsigned.as_bytes()).unwrap();
        assert!(report.contains("Tag: 'MAUV'"), "{report}");
    }

    #[test]
    fn test_build_unsigned_validation() {
        let base = || MauvRecordBuilder::new().min_security_version_bl0(1);
        assert!(base().build_unsigned().is_ok());

        // The floor must be set, and 0 raises nothing.
        assert_err_contains(MauvRecordBuilder::new().build_unsigned(), "must be > 0");

        // u32::MAX is representable on the wire.
        let max = base()
            .min_security_version_bl0(u32::MAX)
            .build_unsigned()
            .unwrap();
        assert_eq!(
            descriptor(max.as_bytes()).min_security_version_bl0,
            u32::MAX
        );
    }

    #[test]
    fn test_from_json() {
        let unsigned = MauvRecordBuilder::from_json(r#"{ "min_security_version_bl0": 7 }"#)
            .unwrap()
            .build_unsigned()
            .unwrap();
        assert_eq!(unsigned.as_bytes(), GOLDEN_N7);
    }

    #[test]
    fn test_from_json_errors() {
        let cases = [
            // Invalid JSON syntax.
            ("{ invalid json }", "Failed to parse JSON config"),
            // The floor is required.
            ("{}", "missing field"),
            // A typo must not be silently ignored.
            (
                r#"{ "min_security_version_bl0": 3, "min_securty_version_bl0": 4 }"#,
                "unknown field",
            ),
            // The MAUV record has no vendor or family.
            (
                r#"{ "min_security_version_bl0": 3, "image_family": "EARLGREY" }"#,
                "unknown field",
            ),
            // Out of the u32 range, or the wrong type.
            (r#"{ "min_security_version_bl0": -1 }"#, "invalid value"),
            (
                r#"{ "min_security_version_bl0": 4294967296 }"#,
                "invalid value",
            ),
            (r#"{ "min_security_version_bl0": "3" }"#, "invalid type"),
        ];
        for (json, needle) in cases {
            assert_err_contains(MauvRecordBuilder::from_json(json), needle);
        }

        // N = 0 parses, but is rejected when the record is built.
        assert_err_contains(
            MauvRecordBuilder::from_json(r#"{ "min_security_version_bl0": 0 }"#)
                .unwrap()
                .build_unsigned(),
            "must be > 0",
        );
    }

    #[test]
    fn test_from_json_file_missing() {
        assert_err_contains(
            MauvRecordBuilder::from_json_file("/nonexistent/mauv.json"),
            "Failed to read",
        );
    }

    #[test]
    fn test_unsigned_from_bytes() {
        // Round-trips a built record.
        let built = MauvRecordBuilder::new()
            .min_security_version_bl0(9)
            .build_unsigned()
            .unwrap();
        let reparsed = UnsignedMauvRecord::from_bytes(built.as_bytes()).unwrap();
        assert_eq!(reparsed.as_bytes(), built.as_bytes());

        assert_err_contains(
            UnsignedMauvRecord::from_bytes(&vec![0u8; 15]),
            "4-byte aligned",
        );
        assert_err_contains(
            UnsignedMauvRecord::from_bytes(&vec![0u8; Mauv::MAX_UNSIGNED_BYTES + 4]),
            "exceeds limit (6136 bytes)",
        );

        // A key rotation record is not a MAUV record.
        let krot = KrrRecordBuilder::new()
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::P256,
                [0x42u8; 32],
            )
            .build_unsigned()
            .unwrap();
        assert_err_contains(
            UnsignedMauvRecord::from_bytes(krot.as_bytes()),
            "No 'MAUV' descriptor",
        );
    }
}
