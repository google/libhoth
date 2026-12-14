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

pub use validator::cast_exact_leaf;
pub use validator::check_header_allow_padding;
pub use validator::check_header_no_padding;
pub use validator::extract_ascii_name;
pub use validator::for_each_child_exact;
pub use validator::parse_and_validate_sigc;
pub use validator::parse_single_root;
pub use validator::validate_meas_item;
pub use validator::validate_pkey_item;
pub use validator::validate_sigc_structure;
pub use validator::validate_sign_item;
pub use validator::validate_vers_item;
pub use validator::validate_vers_item_with_options;

/// Structured validation and verification errors for `ImageDescriptor` 2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    MalformedTlvStream,
    NonZeroReservedOrFlags,
    NonZeroPaddingBytes,
    InvalidAsciiString,
    InvalidImageDomain,
    MissingMeasurementDigest { group: u32 },
    MalformedSignatureContainer,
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
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::Measurement;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use openprot_tlv::TlvAny;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;
    use openprot_tlv::TlvObject;
    use zerocopy::IntoBytes;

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
}
