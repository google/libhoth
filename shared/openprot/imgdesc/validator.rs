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

//! `#![no_std]`, zero-allocation structural and layout validator for
//! `ImageDescriptorContainer` (`IMGC`) and `ImageDescriptor` (`IMGD`).

use crate::ValidationError;
use crypto_tlv::HybridP256MlDsa44PublicMaterial;
use crypto_tlv::HybridP256MlDsa44Signature;
use crypto_tlv::HybridP256SlhDsaPublicMaterial;
use crypto_tlv::HybridP256SlhDsaSignature;
use crypto_tlv::MlDsa44PublicMaterial;
use crypto_tlv::MlDsa44Signature;
use crypto_tlv::P256PublicMaterial;
use crypto_tlv::P256Signature;
use crypto_tlv::PublicKey;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::Rsa2048PublicMaterial;
use crypto_tlv::Rsa3072PublicMaterial;
use crypto_tlv::Rsa4096PublicMaterial;
use crypto_tlv::Sha2_256Digest;
use crypto_tlv::Sha2_384Digest;
use crypto_tlv::Sha2_512Digest;
use crypto_tlv::Sha3_256Digest;
use crypto_tlv::Sha3_384Digest;
use crypto_tlv::Sha3_512Digest;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use crypto_tlv::SignatureExt;
use crypto_tlv::SignatureSignature;
use crypto_tlv::SlhDsaPublicMaterial;
use crypto_tlv::SlhDsaSignature;
use imgdesc_tlv::ImageDomain;
use imgdesc_tlv::ImageVersion;
use imgdesc_tlv::ImageVersionExt;
use imgdesc_tlv::Measurement;
use imgdesc_tlv::PayloadVersion;
use openprot_tlv::TlvAny;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Validates and extracts a fixed-width 8-byte ASCII name (`image_vendor`, `image_family`, `Region.name`).
///
/// The field must contain 1..=8 printable ASCII graphic characters (`0x21..=0x7e`)
/// and any remaining bytes after the first `0x00` must also be `0x00`.
/// If all 8 bytes are filled with printable ASCII characters (no `0x00` terminator),
/// the slice safely terminates at length 8 without reading past the array.
pub fn extract_ascii_name(bytes: &[u8; 8]) -> Result<&str, ValidationError> {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if len == 0 {
        return Err(ValidationError::InvalidAsciiString);
    }
    let (prefix, suffix) = bytes
        .split_at_checked(len)
        .ok_or(ValidationError::InvalidAsciiString)?;
    if !prefix.iter().all(u8::is_ascii_graphic) {
        return Err(ValidationError::InvalidAsciiString);
    }
    if suffix.iter().any(|&b| b != 0) {
        return Err(ValidationError::InvalidAsciiString);
    }
    core::str::from_utf8(prefix).map_err(|_| ValidationError::InvalidAsciiString)
}

/// Validates a TLV header for a fixed-size leaf or container that carries no byte padding.
pub fn check_header_no_padding(header: &TlvHeader) -> Result<(), ValidationError> {
    if header.reserved != 0 || header.flags.into_bits() != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if header.word_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

/// Validates a TLV header that may carry `0..=3` zero-filled trailing padding bytes.
pub fn check_header_allow_padding(
    header: &TlvHeader,
    payload_words: &[u32],
    require_nonempty: bool,
) -> Result<(), ValidationError> {
    if header.reserved != 0 || (header.flags.into_bits() >> 2) != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if header.word_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let pad = usize::from(header.flags.padding_bytes());
    let raw_bytes = payload_words.as_bytes();
    let unpadded_len = raw_bytes
        .len()
        .checked_sub(pad)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if require_nonempty && unpadded_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let (_, pad_bytes) = raw_bytes
        .split_at_checked(unpadded_len)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if pad_bytes.iter().any(|&b| b != 0) {
        return Err(ValidationError::NonZeroPaddingBytes);
    }
    Ok(())
}

/// Iterates all direct children in `extra` via [`TlvAny`], verifying that child word lengths
/// sum to `extra.len()` so truncated headers/payloads and trailing gaps are rejected.
pub fn for_each_child_exact<'a>(
    extra: &'a [u32],
    mut f: impl FnMut(TlvItem<'a, TlvAny>) -> Result<(), ValidationError>,
) -> Result<usize, ValidationError> {
    let mut consumed = 0usize;
    let mut count = 0usize;
    for child in TlvData::overlay(extra).iter::<TlvAny>() {
        consumed = consumed
            .checked_add(child.container.as_words().len())
            .ok_or(ValidationError::MalformedTlvStream)?;
        count = count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        f(child)?;
    }
    if consumed != extra.len() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(count)
}

/// Parses `bytes` as a single root TLV container consuming the entire buffer.
pub fn parse_single_root(bytes: &[u8]) -> Result<TlvItem<'_, TlvAny>, ValidationError> {
    let words = <[u32]>::ref_from_bytes(bytes).map_err(|_| ValidationError::MalformedTlvStream)?;
    let (hdr_words, _) = words
        .split_at_checked(2)
        .ok_or(ValidationError::MalformedTlvStream)?;
    let hdr = TlvHeader::ref_from_bytes(hdr_words.as_bytes())
        .map_err(|_| ValidationError::MalformedTlvStream)?;
    check_header_no_padding(hdr)?;

    let data = TlvData::overlay(words);
    let first = data
        .iter::<TlvAny>()
        .next()
        .ok_or(ValidationError::MalformedTlvStream)?;
    if first.container.as_words().len() != words.len() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(first)
}

/// Casts `item` to fixed-size leaf `T`, verifying zero header padding and no extra trailing words.
pub fn cast_exact_leaf<'a, T: TlvObject>(
    item: &TlvItem<'a, TlvAny>,
) -> Result<TlvItem<'a, T>, ValidationError> {
    check_header_no_padding(&item.container.header)?;
    let typed = item
        .cast::<T>()
        .ok_or(ValidationError::MalformedTlvStream)?;
    if !typed.extra.is_empty() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(typed)
}

fn validate_digest_leaf(
    item: &TlvItem<'_, TlvAny>,
    allow_512: bool,
) -> Result<bool, ValidationError> {
    match item.container.header.tag {
        Sha2_256Digest::TAG => {
            cast_exact_leaf::<Sha2_256Digest>(item)?;
            Ok(true)
        }
        Sha3_256Digest::TAG => {
            cast_exact_leaf::<Sha3_256Digest>(item)?;
            Ok(true)
        }
        Sha2_384Digest::TAG => {
            cast_exact_leaf::<Sha2_384Digest>(item)?;
            Ok(true)
        }
        Sha3_384Digest::TAG => {
            cast_exact_leaf::<Sha3_384Digest>(item)?;
            Ok(true)
        }
        Sha2_512Digest::TAG if allow_512 => {
            cast_exact_leaf::<Sha2_512Digest>(item)?;
            Ok(true)
        }
        Sha3_512Digest::TAG if allow_512 => {
            cast_exact_leaf::<Sha3_512Digest>(item)?;
            Ok(true)
        }
        _ => {
            check_header_allow_padding(&item.container.header, &item.container.payload, false)?;
            Ok(false)
        }
    }
}

/// Validates a `PayloadVersion` (`VERS`) item and its optional `ImageVersion` (`IVER`) child.
pub fn validate_vers_item(vers: &TlvItem<'_, PayloadVersion>) -> Result<(), ValidationError> {
    validate_vers_item_with_options(vers, true)
}

/// Validates a `PayloadVersion` (`VERS`) item with configurable `ASCII(Z)` enforcement on
/// `image_vendor` and `image_family`.
pub fn validate_vers_item_with_options(
    vers: &TlvItem<'_, PayloadVersion>,
    require_ascii_names: bool,
) -> Result<(), ValidationError> {
    check_header_no_padding(&vers.container.header)?;
    if require_ascii_names {
        extract_ascii_name(&vers.data.image_vendor.name)?;
        extract_ascii_name(&vers.data.image_family.name)?;
    }

    match vers.data.image_domain {
        ImageDomain::PROD | ImageDomain::DEV | ImageDomain::TEST => {}
        _ => return Err(ValidationError::InvalidImageDomain),
    }

    let mut iver_count = 0usize;
    for_each_child_exact(vers.extra, |child| {
        if child.container.header.tag == ImageVersion::TAG {
            check_header_allow_padding(&child.container.header, &child.container.payload, true)?;
            iver_count = iver_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            if iver_count > 1 {
                return Err(ValidationError::MalformedTlvStream);
            }
            let iver = child
                .cast::<ImageVersion>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            let ver_bytes = iver.version();
            if ver_bytes.is_empty() || !ver_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return Err(ValidationError::InvalidAsciiString);
            }
        } else {
            check_header_allow_padding(&child.container.header, &child.container.payload, false)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Validates a `Measurement` (`MEAS`) item and its single digest leaf.
pub fn validate_meas_item(meas: &TlvItem<'_, Measurement>) -> Result<(), ValidationError> {
    check_header_no_padding(&meas.container.header)?;
    let mut has_known_digest = false;
    let count = for_each_child_exact(meas.extra, |child| {
        if validate_digest_leaf(&child, true)? {
            has_known_digest = true;
        }
        Ok(())
    })?;
    if count != 1 {
        return Err(ValidationError::MalformedTlvStream);
    }
    if !has_known_digest {
        return Err(ValidationError::MissingMeasurementDigest {
            group: meas.data.measurement_group,
        });
    }
    Ok(())
}

/// Validates a `PublicKey` (`PKEY`) item and its single key-material leaf.
pub fn validate_pkey_item(pkey: &TlvItem<'_, PublicKey>) -> Result<(), ValidationError> {
    check_header_no_padding(&pkey.container.header)?;
    let count = for_each_child_exact(pkey.extra, |child| {
        match child.container.header.tag {
            P256PublicMaterial::TAG => {
                cast_exact_leaf::<P256PublicMaterial>(&child)?;
            }
            SlhDsaPublicMaterial::TAG => {
                cast_exact_leaf::<SlhDsaPublicMaterial>(&child)?;
            }
            MlDsa44PublicMaterial::TAG => {
                cast_exact_leaf::<MlDsa44PublicMaterial>(&child)?;
            }
            HybridP256SlhDsaPublicMaterial::TAG => {
                cast_exact_leaf::<HybridP256SlhDsaPublicMaterial>(&child)?;
            }
            HybridP256MlDsa44PublicMaterial::TAG => {
                cast_exact_leaf::<HybridP256MlDsa44PublicMaterial>(&child)?;
            }
            Rsa2048PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa2048PublicMaterial>(&child)?;
            }
            Rsa3072PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa3072PublicMaterial>(&child)?;
            }
            Rsa4096PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa4096PublicMaterial>(&child)?;
            }
            _ => {
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
            }
        }
        Ok(())
    })?;
    if count != 1 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

/// Validates a `Signature` (`SIGN`) item and its single signature leaf.
pub fn validate_sign_item(sign: &TlvItem<'_, Signature>) -> Result<(), ValidationError> {
    check_header_no_padding(&sign.container.header)?;
    let count = for_each_child_exact(sign.extra, |child| {
        match child.container.header.tag {
            P256Signature::TAG => {
                cast_exact_leaf::<P256Signature>(&child)?;
            }
            SlhDsaSignature::TAG => {
                cast_exact_leaf::<SlhDsaSignature>(&child)?;
            }
            MlDsa44Signature::TAG => {
                cast_exact_leaf::<MlDsa44Signature>(&child)?;
            }
            HybridP256SlhDsaSignature::TAG => {
                cast_exact_leaf::<HybridP256SlhDsaSignature>(&child)?;
            }
            HybridP256MlDsa44Signature::TAG => {
                cast_exact_leaf::<HybridP256MlDsa44Signature>(&child)?;
            }
            _ => {
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
            }
        }
        Ok(())
    })?;
    if count != 1 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

/// Validates a single `SignatureContainer` (`SIGC`) structure (`PKEY` + `SIGN` algorithm pairing).
pub fn validate_sigc_structure(
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    check_header_no_padding(&sigc.container.header)?;

    let mut pkey_count = 0usize;
    let mut sign_count = 0usize;
    let mut seen_sign = false;

    for_each_child_exact(sigc.extra, |child| {
        if child.container.header.tag == PublicKey::TAG {
            if seen_sign {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            pkey_count = pkey_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let pkey = child
                .cast::<PublicKey>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_pkey_item(&pkey)?;
        } else if child.container.header.tag == Signature::TAG {
            seen_sign = true;
            sign_count = sign_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let sign = child
                .cast::<Signature>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_sign_item(&sign)?;
        } else {
            check_header_allow_padding(&child.container.header, &child.container.payload, false)?;
        }
        Ok(())
    })?;

    if pkey_count != 1 || sign_count != 1 {
        return Err(ValidationError::MalformedSignatureContainer);
    }

    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let sign = sigc
        .signature()
        .ok_or(ValidationError::MalformedSignatureContainer)?;

    match (pkey.key_material(), sign.signature()) {
        (Some(PublicKeyKeyMaterial::P256(_)), Some(SignatureSignature::P256(_)))
        | (Some(PublicKeyKeyMaterial::Mldsa(_)), Some(SignatureSignature::Mldsa(_)))
        | (
            Some(PublicKeyKeyMaterial::HybridP256Mldsa(_)),
            Some(SignatureSignature::HybridP256Mldsa(_)),
        )
        | (Some(PublicKeyKeyMaterial::Slhdsa(_)), Some(SignatureSignature::Slhdsa(_)))
        | (
            Some(PublicKeyKeyMaterial::HybridP256Slhdsa(_)),
            Some(SignatureSignature::HybridP256Slhdsa(_)),
        ) => Ok(()),
        _ => Err(ValidationError::MalformedSignatureContainer),
    }
}

/// Parses and validates a standalone detached `SignatureContainer` (`SIGC`) buffer.
pub fn parse_and_validate_sigc(
    bytes: &[u8],
) -> Result<TlvItem<'_, SignatureContainer>, ValidationError> {
    let first = parse_single_root(bytes)?;
    let sigc = first
        .cast::<SignatureContainer>()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    validate_sigc_structure(&sigc)?;
    Ok(sigc)
}
