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

//! `ImageDescriptor` 2.0 (`IMGC` / `IMGD`) validation, verification,
//! region measurement, and signing traits for `#![no_std]` firmware and host tooling.

#![no_std]

pub mod validator;

use imgdesc_tlv::ImageDescriptor;
use openprot_tlv::TlvItem;

pub use validator::cast_exact_leaf;
pub use validator::check_header_allow_padding;
pub use validator::check_header_no_padding;
pub use validator::extract_ascii_name;
pub use validator::for_each_child_exact;
pub use validator::parse_and_validate_imgd;
pub use validator::parse_and_validate_imgd_with_options;
pub use validator::parse_and_validate_sigc;
pub use validator::parse_single_root;
pub use validator::validate_imgd_structure;
pub use validator::validate_imgd_structure_with_options;
pub use validator::validate_meas_item;
pub use validator::validate_pkey_item;
pub use validator::validate_sigc_structure;
pub use validator::validate_sign_item;
pub use validator::validate_vers_item;
pub use validator::validate_vers_item_with_options;

/// Fixed 16-byte identifier for a primary `ImageDescriptor` (`"ImageDescriptor\0"`).
pub const IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"ImageDescriptor\0";

/// Fixed 16-byte identifier for a subordinate `ImageDescriptor` (`"SubImgDescriptor"`).
pub const SUB_IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"SubImgDescriptor";

/// Earl Grey target firmware `IMGD` buffer budget (`2 KiB`, or `512` 32-bit words).
///
/// Enforced today because Earl Grey firmware keeps the full `IMGD` in internal RAM inside the
/// `6 KiB` firmware validation scratch buffer (split into `512` words for `IMGD` plus `1,024`
/// words for the `SIGC`/`KROT` work tail) against SPI flash TOCTOU and passes a contiguous
/// `&[u8]` slice to signature verification; an incremental `SHAKE256` `mu` API can lift this
/// `2 KiB` ceiling in the future without extra SRAM.
///
/// Generic `ValidationOptions::default()` leaves `max_imgd_bytes` unconstrained (`None`),
/// whereas `ValidationOptions::earlgrey()` enforces this `2 KiB` ceiling.
pub const MAX_FIRMWARE_IMGD_SIZE_BYTES: usize = 2048;

/// Default flash region alignment (`4 KiB` SPI erase sector granularity).
pub const REGION_ALIGNMENT: u32 = 4096;

/// Default primary descriptor and `write_protect` alignment (`64 KiB` SPI NOR lockdown sector).
pub const DEFAULT_LOCKDOWN_ALIGNMENT: u32 = 0x1_0000;

/// Configurable structural and layout validation constraints for `IMGD` and `IMGC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOptions {
    /// Expected flash byte offset of `IMGC` or `IMGD` (if known by the caller).
    pub expected_descriptor_offset: Option<u32>,
    /// Optional total flash capacity in bytes to bound-check `REGN.offset + REGN.size`.
    pub flash_size: Option<u32>,
    /// Optional maximum `IMGD` container size in bytes (`None` allows any valid TLV size).
    pub max_imgd_bytes: Option<usize>,
    /// Required byte alignment for primary `"ImageDescriptor\0"` `descriptor_offset`
    /// (`"SubImgDescriptor"` always requires 4-byte TLV word alignment).
    pub descriptor_alignment: u32,
    /// Required byte alignment for every `REGN.offset` and `REGN.size`.
    pub region_alignment: u32,
    /// Required byte alignment for `REGN.offset` and `REGN.size` when `write_protect = true`.
    pub write_protect_alignment: u32,
    /// Enforce 1..=8 graphic ASCII (`0x21..=0x7e`) + NUL padding on `image_vendor`,
    /// `image_family`, and `REGN.name`.
    pub require_ascii_names: bool,
}

impl ValidationOptions {
    /// Returns the standard policy (`64 KiB` primary descriptor & `write_protect` alignment,
    /// `4 KiB` region alignment, `ASCII(Z)` names, and unconstrained `IMGD` size).
    pub const fn new() -> Self {
        Self {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            region_alignment: REGION_ALIGNMENT,
            write_protect_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            require_ascii_names: true,
        }
    }

    /// Returns the minimal wire-framing policy (`4`-byte alignment, unconstrained `IMGD` size,
    /// and arbitrary 8-byte vendor/family/region identifiers).
    pub const fn permissive() -> Self {
        Self {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: 4,
            region_alignment: 4,
            write_protect_alignment: 4,
            require_ascii_names: false,
        }
    }

    /// Returns the Earl Grey target firmware policy (`64 KiB` lockdown alignment, `4 KiB`
    /// region alignment, `ASCII(Z)` names, and `max_imgd_bytes = Some(2048)`).
    pub const fn earlgrey() -> Self {
        Self {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: Some(MAX_FIRMWARE_IMGD_SIZE_BYTES),
            descriptor_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            region_alignment: REGION_ALIGNMENT,
            write_protect_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            require_ascii_names: true,
        }
    }

    /// Sets `expected_descriptor_offset` and `flash_size` on `self`.
    pub const fn with_offsets(
        mut self,
        expected_descriptor_offset: Option<u32>,
        flash_size: Option<u32>,
    ) -> Self {
        self.expected_descriptor_offset = expected_descriptor_offset;
        self.flash_size = flash_size;
        self
    }

    /// Returns `true` when `align` is a power-of-two byte boundary of at least `4` bytes.
    pub const fn is_valid_alignment(align: u32) -> bool {
        align >= 4 && align.is_power_of_two()
    }

    /// Returns `true` when all three configured alignments are powers of two `>= 4` bytes.
    pub const fn has_valid_alignments(&self) -> bool {
        Self::is_valid_alignment(self.descriptor_alignment)
            && Self::is_valid_alignment(self.region_alignment)
            && Self::is_valid_alignment(self.write_protect_alignment)
    }
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Structured validation and verification errors for `ImageDescriptor` 2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    MalformedTlvStream,
    NonZeroReservedOrFlags,
    NonZeroPaddingBytes,
    OutOfOrderOrInterleavedSubTlv,
    MissingImageDescriptor,
    InvalidIdentifier,
    DescriptorOffsetMismatch {
        expected: u32,
        actual: u32,
    },
    MissingVersion,
    DuplicateVersion,
    MissingImageVersionString,
    InvalidAsciiString,
    InvalidImageDomain,
    MissingRegions,
    UnalignedRegion {
        index: usize,
        offset: u32,
        size: u32,
    },
    RegionOutOfBounds {
        index: usize,
        offset: u32,
        size: u32,
    },
    RegionOverlap {
        index_a: usize,
        index_b: usize,
    },
    DescriptorRegionMissingOrInvalid,
    DeferredWithoutMeasure {
        index: usize,
    },
    PersistentRegionCannotBeMeasured {
        index: usize,
    },
    UnmeasuredRegionHasNonZeroGroup {
        index: usize,
    },
    InconsistentDeferredFlagInGroup {
        group: u32,
    },
    MeasurementGroupMismatch {
        group: u32,
    },
    DuplicateMeasurementGroup {
        group: u32,
    },
    MissingMeasurementDigest {
        group: u32,
    },
    InvalidEmbeddedPublicKey,
    MalformedSignatureContainer,
    DescriptorTooLarge,
}

/// Structure-validating trait: checks TLV wire framing, canonical section grouping,
/// region bounds, configurable sector alignment, pairwise non-overlap, descriptor containment,
/// and 1-to-1 `MEAS` group mappings.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `HostStructureValidator`
/// - Earl Grey target firmware: `EarlgreyStructureValidator`
pub trait StructureValidator {
    /// Returns configurable alignment, IMGD size, bounds, and ASCII(Z) options.
    fn validation_options(&self) -> ValidationOptions {
        ValidationOptions::default()
    }
    /// Validates a parsed IMGD against self.validation_options() and optional IMGC size.
    #[inline]
    fn validate_descriptor(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        imgc_total_len: Option<u32>,
    ) -> Result<(), ValidationError> {
        validate_imgd_structure_with_options(imgd, &self.validation_options(), imgc_total_len)
    }
    /// Parses raw IMGD bytes (enforcing single-root framing) and validates the IMGD.
    #[inline]
    fn parse_and_validate_descriptor<'a>(
        &self,
        bytes: &'a [u8],
        imgc_total_len: Option<u32>,
    ) -> Result<TlvItem<'a, ImageDescriptor>, ValidationError> {
        parse_and_validate_imgd_with_options(bytes, &self.validation_options(), imgc_total_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_tlv::HybridP256MlDsa44PublicMaterial;
    use crypto_tlv::KeyDomain;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256PublicMaterial;
    use crypto_tlv::P256Signature;
    use crypto_tlv::PublicKey;
    use crypto_tlv::Sha2_256Digest;
    use crypto_tlv::Signature;
    use crypto_tlv::SignatureContainer;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::ImageVersion;
    use imgdesc_tlv::Measurement;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use imgdesc_tlv::Timestamp;
    use openprot_sha256_sw::sha256;
    use openprot_tlv::TlvAny;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;
    use openprot_tlv::TlvObject;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    struct TestValidator {
        expected_offset: Option<u32>,
        flash_size: Option<u32>,
    }

    fn test_opts_4k(expected_offset: Option<u32>, flash_size: Option<u32>) -> ValidationOptions {
        ValidationOptions {
            expected_descriptor_offset: expected_offset,
            flash_size,
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
        }
    }

    impl StructureValidator for TestValidator {
        fn validation_options(&self) -> ValidationOptions {
            test_opts_4k(self.expected_offset, self.flash_size)
        }
    }

    fn build_valid_imgd<'a>(buf: &'a mut [u32], flash: &[u8]) -> &'a [u8] {
        let g1_digest = sha256(&flash[0x0000..0x2000]);
        let g2_digest = sha256(&flash[0x4000..0x5000]);

        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x2000;

        b.add_in::<PayloadVersion, _>(|vers, vb| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            vers.image_timestamp = Timestamp { lo: 100, hi: 0 };
            let _ = vb.add_with_ext::<ImageVersion>(b"1.0.0")?;
            Ok(())
        })
        .unwrap();

        *b.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x2000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_write_protect(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"DEFERRED",
            offset: 0x4000,
            size: 0x1000,
            measurement_group: 2,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_measure_deferred(true),
        };

        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 1;
            let sh22 = mb.add::<Sha2_256Digest>()?;
            sh22.data.as_mut_bytes().copy_from_slice(&g1_digest);
            Ok(())
        })
        .unwrap();

        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 2;
            let sh22 = mb.add::<Sha2_256Digest>()?;
            sh22.data.as_mut_bytes().copy_from_slice(&g2_digest);
            Ok(())
        })
        .unwrap();

        b.finish().into_bytes(buf).unwrap()
    }

    #[test]
    fn test_tlv_framing_and_truncation_attacks() {
        // 1. Truncated header (< 2 words):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC")].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 2. Zero-length TLV (word_len == 0):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 0].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 3. Buffer overflow jump (word_len exceeds buffer):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 10, 0].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 3b. Unparsed trailing words after root container:
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 1, 0, 0xDEAD_BEEF].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 4. Non-zero reserved byte or invalid flags:
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"UNKN"), 0x0001_0001, 0].as_bytes()).err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"UNKN"), 0x0400_0001, 0].as_bytes()).err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );
        // 5. Known fixed leaf (REGN) with wrong word_len (9 instead of 7):
        let bad_regn_words = [Region::TAG, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let bad_regn_any = TlvData::overlay(&bad_regn_words)
            .iter::<TlvAny>()
            .next()
            .unwrap();
        assert_eq!(
            cast_exact_leaf::<Region>(&bad_regn_any).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 6. Non-zero padding byte in IVER inside VERS:
        let mut vers_words = [0u32; 13];
        vers_words[0] = PayloadVersion::TAG;
        vers_words[1] = 11; // 8 fixed + 3 IVER words
        vers_words[3..5]
            .as_mut_bytes()
            .copy_from_slice(b"GOOGLE\0\0");
        vers_words[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        vers_words[7] = ImageDomain::PROD.0;
        vers_words[10] = u32::from_le_bytes(*b"IVER");
        vers_words[11] = 0x0100_0001; // 1 word, padding_bytes = 1
        vers_words[12] = u32::from_le_bytes(*b"1.0X"); // trailing byte 'X' != 0
        let vers_item = TlvData::overlay(&vers_words)
            .iter::<PayloadVersion>()
            .next()
            .unwrap();
        assert_eq!(
            validate_vers_item(&vers_item),
            Err(ValidationError::NonZeroPaddingBytes)
        );
        // 7. Multiple children inside oneof container (MEAS with 2 digests):
        let mut meas_words = [0u32; 21];
        meas_words[0] = Measurement::TAG;
        meas_words[1] = 19; // 1 fixed + 9 + 9
        meas_words[2] = 1; // group 1
        meas_words[3] = Sha2_256Digest::TAG;
        meas_words[4] = 8;
        meas_words[13] = Sha2_256Digest::TAG;
        meas_words[14] = 8;
        let meas_item = TlvData::overlay(&meas_words)
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert_eq!(
            validate_meas_item(&meas_item),
            Err(ValidationError::MalformedTlvStream)
        );
    }

    #[test]
    fn test_ascii_string_and_null_terminator_bounds() {
        // Completely filled 8-byte string without zero-padding is valid and bounded to 8 bytes:
        assert_eq!(extract_ascii_name(b"BOOTLOAD").unwrap(), "BOOTLOAD");
        // Properly zero-padded string:
        assert_eq!(extract_ascii_name(b"BIOS\0\0\0\0").unwrap(), "BIOS");
        // Non-zero bytes after NUL terminator is rejected:
        assert_eq!(
            extract_ascii_name(b"BIOS\0ABC"),
            Err(ValidationError::InvalidAsciiString)
        );
        // Non-ASCII byte is rejected:
        assert_eq!(
            extract_ascii_name(&[b'A', 0xFF, 0, 0, 0, 0, 0, 0]),
            Err(ValidationError::InvalidAsciiString)
        );
        // Empty string is rejected:
        assert_eq!(
            extract_ascii_name(&[0u8; 8]),
            Err(ValidationError::InvalidAsciiString)
        );
    }

    #[test]
    fn test_tag_overloading_word_sizes_and_sigc_downgrade_and_order() {
        // 1. Overloaded tags P256, ML44, M4P2 with wrong fixed word_len under PKEY:
        for (tag, bad_words) in [
            (P256PublicMaterial::TAG, 15u16),
            (P256PublicMaterial::TAG, 17u16),
            (MlDsa44PublicMaterial::TAG, 16u16),
            (MlDsa44PublicMaterial::TAG, 605u16), // SIGN size instead of PKEY (328 words)
            (HybridP256MlDsa44PublicMaterial::TAG, 16u16),
            (HybridP256MlDsa44PublicMaterial::TAG, 621u16), // SIGN size instead of PKEY (344 words)
        ] {
            let mut buf = [0u32; 640];
            buf[0] = PublicKey::TAG;
            buf[1] = 1 + u32::from(bad_words) + 2;
            buf[2] = KeyDomain::PAYLOAD_PROD.0;
            buf[3] = tag;
            buf[4] = u32::from(bad_words);
            let total_words = 2 + (buf[1] as usize);
            let item = TlvData::overlay(&buf[..total_words])
                .iter::<PublicKey>()
                .next()
                .unwrap();
            assert_eq!(
                validate_pkey_item(&item),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 2. Overloaded tags P256, ML44, M4P2 with wrong fixed word_len under SIGN:
        for (tag, bad_words) in [
            (P256Signature::TAG, 15u16),
            (P256Signature::TAG, 17u16),
            (MlDsa44Signature::TAG, 328u16), // PKEY size instead of SIGN (605 words)
            (crypto_tlv::HybridP256MlDsa44Signature::TAG, 344u16), // PKEY size instead of SIGN (621 words)
        ] {
            let mut buf = [0u32; 400];
            buf[0] = Signature::TAG;
            buf[1] = u32::from(bad_words) + 2;
            buf[2] = tag;
            buf[3] = u32::from(bad_words);
            let total_words = 2 + (buf[1] as usize);
            let item = TlvData::overlay(&buf[..total_words])
                .iter::<Signature>()
                .next()
                .unwrap();
            assert_eq!(
                validate_sign_item(&item),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 3. SIGC downgrade mismatch: M4P2 PKEY paired with P256 SIGN:
        let mut mismatch_buf = [0u32; 512];
        let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(&mut mismatch_buf).unwrap();
        sb.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        sb.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<P256Signature>()?;
            Ok(())
        })
        .unwrap();
        let mismatch_bytes = sb.finish().into_bytes(&mismatch_buf).unwrap();
        assert_eq!(
            parse_and_validate_sigc(mismatch_bytes).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // 4. SIGC mismatch: P256 PKEY paired with ML44 SIGN:
        let mut mismatch_buf2 = [0u32; 700];
        let (_, mut sb2) = TlvBuilder::new::<SignatureContainer>(&mut mismatch_buf2).unwrap();
        sb2.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P256PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        sb2.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<MlDsa44Signature>()?;
            Ok(())
        })
        .unwrap();
        let mismatch_bytes2 = sb2.finish().into_bytes(&mismatch_buf2).unwrap();
        assert_eq!(
            parse_and_validate_sigc(mismatch_bytes2).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // 5. Child order violation inside SIGC: SIGN before PKEY:
        let mut order_buf = [0u32; 128];
        let (_, mut ob) = TlvBuilder::new::<SignatureContainer>(&mut order_buf).unwrap();
        ob.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<P256Signature>()?;
            Ok(())
        })
        .unwrap();
        ob.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P256PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        let order_bytes = ob.finish().into_bytes(&order_buf).unwrap();
        assert_eq!(
            parse_and_validate_sigc(order_bytes).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );
    }

    #[test]
    fn test_section_ordering_and_region_invariants() {
        // Out-of-order sub-TLVs inside IMGD (MEAS before REGN):
        let mut buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        b.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 1;
            let _ = mb.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        *b.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x2000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_measure(true),
        };
        let bytes = b.finish().into_bytes(&buf).unwrap();
        let data = TlvData::overlay_bytes(bytes).unwrap();
        let item = data.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item, None, None, None),
            Err(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // Unknown TLV interleaved between two REGNs inside IMGD must be rejected:
        let mut interleave_buf = [0u32; 256];
        let (imgd_il, mut bil) = TlvBuilder::new::<ImageDescriptor>(&mut interleave_buf).unwrap();
        imgd_il.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_il.descriptor_offset = 0x1_0000;
        bil.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *bil.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let partial_bytes = bil.finish().into_bytes(&interleave_buf).unwrap();
        let mut raw_il = [0u32; 64];
        let partial_words = <[u32]>::ref_from_bytes(partial_bytes).unwrap();
        raw_il[..partial_words.len()].copy_from_slice(partial_words);
        let extra_tail = [
            u32::from_le_bytes(*b"UNKN"),
            1,
            0,
            Region::TAG,
            7,
            u32::from_le_bytes(*b"IMG_"),
            u32::from_le_bytes(*b"DESC"),
            0x1_0000,
            0x1000,
            0,
            1,
            0,
        ];
        raw_il[partial_words.len()..partial_words.len() + extra_tail.len()]
            .copy_from_slice(&extra_tail);
        raw_il[1] += extra_tail.len() as u32;
        let total_il_words = partial_words.len() + extra_tail.len();
        assert_eq!(
            parse_and_validate_imgd(raw_il[..total_il_words].as_bytes(), None, None, None).err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // Unaligned region (not 4 KiB aligned):
        let mut buf2 = [0u32; 256];
        let (imgd2, mut b2) = TlvBuilder::new::<ImageDescriptor>(&mut buf2).unwrap();
        imgd2.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd2.descriptor_offset = 0x1_0000;
        b2.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"OPENPROT", // full 8-byte string without NUL!
            };
            vers.image_family = ImageFamily {
                name: *b"BOOTLOAD", // full 8-byte string without NUL!
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b2.add::<Region>().unwrap() = Region {
            name: *b"UNALIGND",
            offset: 0x0100, // not 4096-aligned!
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes2 = b2.finish().into_bytes(&buf2).unwrap();
        let data2 = TlvData::overlay_bytes(bytes2).unwrap();
        let item2 = data2.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item2, None, None, None),
            Err(ValidationError::UnalignedRegion {
                index: 0,
                offset: 0x0100,
                size: 0x1000
            })
        );

        // Overlapping regions:
        let mut buf3 = [0u32; 256];
        let (imgd3, mut b3) = TlvBuilder::new::<ImageDescriptor>(&mut buf3).unwrap();
        imgd3.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd3.descriptor_offset = 0x1_0000;
        b3.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor { name: *b"OPENPROT" };
            vers.image_family = ImageFamily { name: *b"BOOTLOAD" };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b3.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        *b3.add::<Region>().unwrap() = Region {
            name: *b"OVERLAP\0",
            offset: 0x1_1000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes3 = b3.finish().into_bytes(&buf3).unwrap();
        let data3 = TlvData::overlay_bytes(bytes3).unwrap();
        let item3 = data3.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item3, None, None, None),
            Err(ValidationError::RegionOverlap {
                index_a: 0,
                index_b: 1
            })
        );

        // Valid RegionFlags bits 3..=6 (persistent, mailbox, rot_private, subregion) accepted,
        // while reserved bit 7 is rejected:
        let mut buf4 = [0u32; 256];
        let (imgd4, mut b4) = TlvBuilder::new::<ImageDescriptor>(&mut buf4).unwrap();
        imgd4.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd4.descriptor_offset = 0x1_0000;
        b4.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor { name: *b"OPENPROT" };
            vers.image_family = ImageFamily { name: *b"BOOTLOAD" };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b4.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new()
                .with_write_protect(true)
                .with_persistent(true)
                .with_mailbox(true)
                .with_rot_private(true)
                .with_subregion(true),
        };
        let bytes4 = b4.finish().into_bytes(&buf4).unwrap();
        let data4 = TlvData::overlay_bytes(bytes4).unwrap();
        let item4 = data4.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(validate_imgd_structure(&item4, None, None, None), Ok(()));

        let mut bad_flags_bytes = [0u8; 256];
        bad_flags_bytes[..bytes4.len()].copy_from_slice(bytes4);
        // Flip bit 7 (reserved bit) of the Region.flags word (the last 4 bytes of the IMGD):
        let flags_byte_idx = bytes4.len() - 4;
        bad_flags_bytes[flags_byte_idx] |= 0x80;
        let bad_data4 = TlvData::overlay_bytes(&bad_flags_bytes[..bytes4.len()]).unwrap();
        let bad_item4 = bad_data4.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&bad_item4, None, None, None),
            Err(ValidationError::NonZeroReservedOrFlags)
        );
    }

    #[test]
    fn test_persistent_measured_region_rejected() {
        let mut buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        b.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b.add::<Region>().unwrap() = Region {
            name: *b"NVRAM\0\0\0",
            offset: 0x0000,
            size: 0x1000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_persistent(true).with_measure(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes = b.finish().into_bytes(&buf).unwrap();
        let data = TlvData::overlay_bytes(bytes).unwrap();
        let item = data.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item, None, None, None),
            Err(ValidationError::PersistentRegionCannotBeMeasured { index: 0 })
        );
    }

    #[test]
    fn test_configurable_validation_options_alignment_ascii_and_imgd_size() {
        // 1. Default 64 KiB alignment rejects 0x2000 primary descriptor_offset and 0x1000 write_protect:
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut small_buf = [0u32; 256];
        let small_imgd = build_valid_imgd(&mut small_buf, &flash);
        assert_eq!(
            parse_and_validate_imgd(small_imgd, Some(0x2000), Some(0x5000), None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );
        // Adjusted 4 KiB alignment accepts it:
        let opts_4k = test_opts_4k(Some(0x2000), Some(0x5000));
        parse_and_validate_imgd_with_options(small_imgd, &opts_4k, None).unwrap();

        // Non-power-of-two or < 4 alignments (0, 2, 3, 12, 0x3000) are always rejected,
        // even when a specific branch (such as write_protect) is not exercised:
        for bad_align in [0u32, 2, 3, 12, 0x3000] {
            let mut bad_desc = opts_4k;
            bad_desc.descriptor_alignment = bad_align;
            assert!(parse_and_validate_imgd_with_options(small_imgd, &bad_desc, None).is_err());

            let mut bad_reg = opts_4k;
            bad_reg.region_alignment = bad_align;
            assert!(parse_and_validate_imgd_with_options(small_imgd, &bad_reg, None).is_err());

            let mut bad_wp = opts_4k;
            bad_wp.write_protect_alignment = bad_align;
            assert!(parse_and_validate_imgd_with_options(small_imgd, &bad_wp, None).is_err());
        }

        // 2. IMGD > 2 KiB (two embedded ML44 subordinate public keys = ~2,900 bytes):
        let mut large_buf = [0u32; 1024];
        let (imgd_lg, mut blg) = TlvBuilder::new::<ImageDescriptor>(&mut large_buf).unwrap();
        imgd_lg.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_lg.descriptor_offset = 0x1_0000;
        blg.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: [0x80, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00],
            };
            vers.image_family = ImageFamily {
                name: [0xE6, 0x97, 0xA5, 0xE6, 0x9C, 0xAC, 0x00, 0x00],
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *blg.add::<Region>().unwrap() = Region {
            name: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00],
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        for _ in 0..2 {
            blg.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = [0x42u8; 1312];
                Ok(())
            })
            .unwrap();
        }
        let large_bytes = blg.finish().into_bytes(&large_buf).unwrap();
        assert!(large_bytes.len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);

        // Default require_ascii_names = true rejects non-ASCII vendor/family/region names:
        assert_eq!(
            parse_and_validate_imgd(large_bytes, Some(0x1_0000), None, None).err(),
            Some(ValidationError::InvalidAsciiString)
        );

        // Relaxing require_ascii_names accepts both > 2 KiB IMGD and non-ASCII 8-byte names:
        let relaxed_opts = ValidationOptions {
            require_ascii_names: false,
            ..ValidationOptions::default().with_offsets(Some(0x1_0000), None)
        };
        parse_and_validate_imgd_with_options(large_bytes, &relaxed_opts, None).unwrap();

        // Earl Grey 2 KiB cap rejects the > 2 KiB IMGD even when non-ASCII names are allowed:
        let earlgrey_non_ascii = ValidationOptions {
            require_ascii_names: false,
            ..ValidationOptions::earlgrey().with_offsets(Some(0x1_0000), None)
        };
        assert_eq!(
            parse_and_validate_imgd_with_options(large_bytes, &earlgrey_non_ascii, None).err(),
            Some(ValidationError::DescriptorTooLarge)
        );
    }

    #[test]
    fn test_parse_and_validate_descriptor_helpers() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);

        // StructureValidator::parse_and_validate_descriptor happy path & rejections:
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let parsed_imgd = validator
            .parse_and_validate_descriptor(imgd_bytes, Some(0x1000))
            .unwrap();
        assert_eq!(parsed_imgd.data.descriptor_offset, 0x2000);
        validator
            .validate_descriptor(&parsed_imgd, Some(0x1000))
            .unwrap();

        // Wrong expected_descriptor_offset is rejected:
        let wrong_off_validator = TestValidator {
            expected_offset: Some(0x1000),
            flash_size: Some(0x5000),
        };
        assert_eq!(
            wrong_off_validator
                .parse_and_validate_descriptor(imgd_bytes, None)
                .err(),
            Some(ValidationError::DescriptorOffsetMismatch {
                expected: 0x1000,
                actual: 0x2000,
            })
        );

        // Trailing bytes after IMGD violate single-root framing:
        let mut padded_imgd = [0u8; 512];
        padded_imgd[..imgd_bytes.len()].copy_from_slice(imgd_bytes);
        assert_eq!(
            validator
                .parse_and_validate_descriptor(&padded_imgd[..imgd_bytes.len() + 4], None)
                .err(),
            Some(ValidationError::MalformedTlvStream)
        );
    }

    #[test]
    fn test_region_layout_flags_and_measurement_group_invariants() {
        let make_imgd =
            |buf: &mut [u32], desc_offset: u32, regions: &[Region], meas_groups: &[u32]| -> usize {
                let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(buf).unwrap();
                imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
                imgd.descriptor_offset = desc_offset;
                b.add_in::<PayloadVersion, _>(|vers, _| {
                    vers.security_version = 1;
                    vers.image_vendor = ImageVendor {
                        name: *b"GOOGLE\0\0",
                    };
                    vers.image_family = ImageFamily {
                        name: *b"FAM1\0\0\0\0",
                    };
                    vers.image_domain = ImageDomain::PROD;
                    Ok(())
                })
                .unwrap();
                for r in regions {
                    *b.add::<Region>().unwrap() = *r;
                }
                for &g in meas_groups {
                    b.add_in::<Measurement, _>(|m, mb| {
                        m.measurement_group = g;
                        let _ = mb.add::<Sha2_256Digest>()?;
                        Ok(())
                    })
                    .unwrap();
                }
                b.finish().into_bytes(buf).unwrap().len()
            };

        let opts = test_opts_4k(Some(0x2000), Some(0x8000));
        let desc_reg = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };

        // 1. u32::MAX offset + size overflow rejected:
        let mut buf = [0u32; 256];
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"OVF\0\0\0\0\0",
                    offset: 0xFFFF_F000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds {
                index: 0,
                offset: 0xFFFF_F000,
                size: 0x2000,
            })
        );

        // 2. Region exceeds flash_size:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                desc_reg,
                Region {
                    name: *b"OOB\0\0\0\0\0",
                    offset: 0x7000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds {
                index: 1,
                offset: 0x7000,
                size: 0x2000,
            })
        );

        // 3. Zero-size region rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"ZERO\0\0\0\0",
                    offset: 0x0000,
                    size: 0,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds {
                index: 0,
                offset: 0x0000,
                size: 0,
            })
        );

        // 4. Unsorted REGN list with overlapping non-adjacent regions rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"HIGH\0\0\0\0",
                    offset: 0x5000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
                Region {
                    name: *b"MID\0\0\0\0\0",
                    offset: 0x4000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOverlap {
                index_a: 0,
                index_b: 2,
            })
        );

        // 5a. Missing descriptor REGN:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[Region {
                name: *b"CODE\0\0\0\0",
                offset: 0x0000,
                size: 0x1000,
                measurement_group: 0,
                version: 1,
                flags: RegionFlags::new(),
            }],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 5b. Descriptor spilling past REGN.size (imgc_total_len > desc_reg.size):
        let len = make_imgd(&mut buf, 0x2000, &[desc_reg], &[]);
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, Some(0x1004)).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 5c. Descriptor REGN with measure = true rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[Region {
                name: *b"IMGDESC\0",
                offset: 0x2000,
                size: 0x1000,
                measurement_group: 1,
                version: 1,
                flags: RegionFlags::new().with_measure(true),
            }],
            &[1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 6a. Flag invariant: measure_deferred && !measure:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"BADDEF\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new().with_measure_deferred(true),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DeferredWithoutMeasure { index: 0 })
        );

        // 6b. Flag invariant: !measure && measurement_group != 0:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"BADGRP\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 3,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::UnmeasuredRegionHasNonZeroGroup { index: 0 })
        );

        // 6c. Flag invariant: InconsistentDeferredFlagInGroup:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"G1_IMM\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
                Region {
                    name: *b"G1_DEF\0\0",
                    offset: 0x3000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new()
                        .with_measure(true)
                        .with_measure_deferred(true),
                },
            ],
            &[1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::InconsistentDeferredFlagInGroup { group: 1 })
        );

        // 7a. Orphan MEAS group (no matching REGN):
        let len = make_imgd(&mut buf, 0x2000, &[desc_reg], &[9]);
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::MeasurementGroupMismatch { group: 9 })
        );

        // 7b. Missing MEAS for measured group:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"MEAS1\0\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::MeasurementGroupMismatch { group: 1 })
        );

        // 7c. Duplicate MEAS for same group:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"MEAS1\0\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
            ],
            &[1, 1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DuplicateMeasurementGroup { group: 1 })
        );
    }
}
