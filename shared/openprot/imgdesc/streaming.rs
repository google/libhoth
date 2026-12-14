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

//! `#![no_std]`, zero-allocation streaming engine for `ImageDescriptorContainer`
//! (`IMGC`) validation and `KeyRotationRecord` (`KROT`) authorization.
//!
//! Operates over any random-access [`DescriptorSource`] (such as an external SPI flash
//! driver or an in-memory [`SliceSource`]) using caller-supplied scratch buffers so that
//! both constrained target firmware and host tooling execute the exact same parser and
//! authorization state machine.

use crate::DescriptorVerifier;
use crate::MAX_FIRMWARE_IMGD_SIZE_BYTES;
use crate::MeasurementScope;
use crate::RegionHasher;
use crate::StructureValidator;
use crate::ValidationError;
use crate::compute_imgd_digest;
use crate::constant_time_eq;
use crate::key_domain_matches_image_domain;
use crate::validator::check_header_no_padding;
use crate::validator::parse_and_validate_sigc;
use crate::validator::parse_single_root;
use crate::validator::validate_pkey_item;
use crate::verify_all_measurements;
use crypto_tlv::HybridP256MlDsa44Signature;
use crypto_tlv::HybridP256SlhDsaSignature;
use crypto_tlv::KeyDomain;
use crypto_tlv::MlDsa44Signature;
use crypto_tlv::P256Signature;
use crypto_tlv::PublicKey;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use crypto_tlv::SlhDsaSignature;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorContainer;
use imgdesc_tlv::ImageDescriptorExt;
use key_rotation_tlv::Descriptor as KeyRotationRecord;
use key_rotation_tlv::DescriptorExt as KeyRotationRecordExt;
use key_rotation_tlv::ImgDescriptorDigestExt;
use openprot_fingerprints::verify_public_key_matches_fingerprint;
use openprot_sha256_sw::sha256;
use openprot_tlv::TlvAny;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use openprot_tlv::word_size_of;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Maximum `PublicKey` (`PKEY`) container size in 32-bit words (`1,408` bytes; fits `M4P2` `PKEY`).
pub const MAX_PKEY_WORDS: usize = 352;

/// Streaming work-tail scratch budget in 32-bit words (`4 KiB`; fits `M4P2` `SIGC` and
/// `2 KiB KROT + 1,408 B PKEY`).
pub const SIGC_WORK_WORDS: usize = 1024;

/// Earl Grey target firmware `IMGD` buffer budget in 32-bit words (`512` words = `2 KiB`).
pub const MAX_FIRMWARE_IMGD_WORDS: usize = MAX_FIRMWARE_IMGD_SIZE_BYTES / 4;

/// Combined Earl Grey target firmware validation scratch buffer in 32-bit words
/// (`512` words `IMGD` + `1,024` words `SIGC`/`KROT` work tail = `6 KiB`).
pub const VALIDATION_SCRATCH_WORDS: usize = MAX_FIRMWARE_IMGD_WORDS + SIGC_WORK_WORDS;

/// Default capacity hint for streamed `SIGC` span and authorization tables.
pub const MAX_STREAMED_SIGCS: usize = 16;

const IMGC_PREFIX_WORDS: usize =
    word_size_of::<TlvHeader>() + word_size_of::<ImageDescriptorContainer>();
const SIGC_PREFIX_WORDS: usize = word_size_of::<TlvHeader>() + word_size_of::<SignatureContainer>();
const SIGN_PREFIX_WORDS: usize = word_size_of::<TlvHeader>() + word_size_of::<Signature>();

const _: () = {
    assert!(MAX_FIRMWARE_IMGD_SIZE_BYTES.is_multiple_of(4));
    assert!(MAX_PKEY_WORDS <= SIGC_WORK_WORDS);
    assert!(VALIDATION_SCRATCH_WORDS == MAX_FIRMWARE_IMGD_WORDS + SIGC_WORK_WORDS);
};

/// Random-access byte source for streaming `ImageDescriptorContainer` (`IMGC`) parsing.
///
/// # Implementors
/// - Host tooling and unit tests: [`SliceSource`]
/// - Target firmware: external SPI flash adapter
pub trait DescriptorSource {
    /// Returns the total accessible length of the underlying source in bytes.
    fn total_len(&self) -> usize;

    /// Reads `out.len()` bytes starting at byte `offset` into `out`.
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError>;
}

/// In-memory byte-slice implementation of [`DescriptorSource`].
#[derive(Debug, Clone, Copy)]
pub struct SliceSource<'a>(pub &'a [u8]);

impl DescriptorSource for SliceSource<'_> {
    #[inline]
    fn total_len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError> {
        let end = offset
            .checked_add(out.len())
            .ok_or(ValidationError::FlashReadError)?;
        let src = self
            .0
            .get(offset..end)
            .ok_or(ValidationError::FlashReadError)?;
        out.copy_from_slice(src);
        Ok(())
    }
}

/// Compact flash/source byte span for a validated `SignatureContainer` (`SIGC`) and its
/// embedded `PublicKey` (`PKEY`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigcSpan {
    pub sigc_offset: u32,
    pub sigc_words: u16,
    pub pkey_offset: u32,
    pub pkey_words: u16,
}

/// Compact authorization record linking a `SIGC` index to its matched `KROT` `KFIP` index
/// (or `u16::MAX` when authorized solely via `KROT.IDDG`) and the `SHA-256` digest of its
/// validated `PKEY` TLV container bytes to prevent external-bus TOCTOU substitution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorizedSigc {
    pub sigc_idx: u8,
    pub key_index: u16,
    pub pkey_sha256: [u8; 32],
}

/// Result metadata produced by streaming `SIGC` and `KROT` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSigcInfo {
    /// Zero-based index of the verified `SIGC` within the container.
    pub sigc_idx: usize,
    /// Zero-based `KROT` `KFIP` index, or `u16::MAX` for `IDDG`-only or self-consistent mode.
    pub key_index: u16,
    /// `SHA-256(IMGD)` digest over the complete `IMGD` TLV container bytes.
    pub imgd_digest: [u8; 32],
    /// `SHA-256(PKEY)` digest over the complete verified `PKEY` TLV container bytes.
    pub pkey_sha256: [u8; 32],
    /// Optional `KROT` `LegacyImageFamily` (`LGIF`) value when present.
    pub legacy_image_family: Option<u32>,
}

fn read_header_at<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<TlvHeader, ValidationError> {
    let mut hdr_words = [0_u32; 2];
    source.read_at(offset, hdr_words.as_mut_bytes())?;
    TlvHeader::read_from_bytes(hdr_words.as_bytes())
        .map_err(|_| ValidationError::MalformedTlvStream)
}

fn read_imgc_bounds<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<(usize, usize), ValidationError> {
    if offset
        .checked_add(IMGC_PREFIX_WORDS * 4)
        .is_none_or(|end| end > source.total_len())
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    let header = read_header_at(source, offset)?;
    check_header_no_padding(&header)?;

    let total_words = 2usize
        .checked_add(usize::from(header.word_len))
        .ok_or(ValidationError::MalformedTlvStream)?;
    let total_bytes = total_words
        .checked_mul(4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if offset
        .checked_add(total_bytes)
        .is_none_or(|end| end > source.total_len())
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    if header.tag != ImageDescriptorContainer::TAG {
        return Err(ValidationError::MissingImageDescriptor);
    }
    if total_words < IMGC_PREFIX_WORDS.saturating_add(2) {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((total_words, total_bytes))
}

fn check_source_child_allow_padding<S: DescriptorSource + ?Sized>(
    source: &S,
    child_offset: usize,
    child_hdr: &TlvHeader,
    child_words: usize,
) -> Result<(), ValidationError> {
    if child_hdr.reserved != 0 || (child_hdr.flags.into_bits() >> 2) != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if child_hdr.word_len == 0 || child_words < 3 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let pad = usize::from(child_hdr.flags.padding_bytes());
    if pad > 0 {
        let last_word_offset = child_offset
            .checked_add(
                child_words
                    .checked_sub(1)
                    .and_then(|w| w.checked_mul(4))
                    .ok_or(ValidationError::MalformedTlvStream)?,
            )
            .ok_or(ValidationError::MalformedTlvStream)?;
        let mut last_word = [0_u8; 4];
        source.read_at(last_word_offset, &mut last_word)?;
        let unpadded = 4usize
            .checked_sub(pad)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let pad_bytes = last_word
            .get(unpadded..)
            .ok_or(ValidationError::MalformedTlvStream)?;
        if pad_bytes.iter().any(|&b| b != 0) {
            return Err(ValidationError::NonZeroPaddingBytes);
        }
    }
    Ok(())
}

/// Scans `IMGC` child headers when the first child is not `IMGD` to preserve exact
/// error classification (`OutOfOrderOrInterleavedSubTlv` vs `MissingImageDescriptor` vs
/// child framing errors).
fn classify_non_imgd_first_child<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
    total_words: usize,
) -> ValidationError {
    let mut rel_words = IMGC_PREFIX_WORDS;
    while rel_words < total_words {
        if total_words.saturating_sub(rel_words) < 2 {
            return ValidationError::MalformedTlvStream;
        }
        let Some(child_offset) = rel_words.checked_mul(4).and_then(|b| offset.checked_add(b))
        else {
            return ValidationError::MalformedTlvStream;
        };
        let child_hdr = match read_header_at(source, child_offset) {
            Ok(h) => h,
            Err(e) => return e,
        };
        let Some(child_words) = 2usize.checked_add(usize::from(child_hdr.word_len)) else {
            return ValidationError::MalformedTlvStream;
        };
        if rel_words
            .checked_add(child_words)
            .is_none_or(|end| end > total_words)
        {
            return ValidationError::MalformedTlvStream;
        }
        if child_hdr.tag == ImageDescriptor::TAG {
            return ValidationError::OutOfOrderOrInterleavedSubTlv;
        } else if child_hdr.tag == SignatureContainer::TAG {
            if let Err(e) = check_header_no_padding(&child_hdr) {
                return e;
            }
        } else if let Err(e) =
            check_source_child_allow_padding(source, child_offset, &child_hdr, child_words)
        {
            return e;
        }
        let Some(next_rel) = rel_words.checked_add(child_words) else {
            return ValidationError::MalformedTlvStream;
        };
        rel_words = next_rel;
    }
    ValidationError::MissingImageDescriptor
}

fn find_pkey_span_in_sigc(
    sigc: &TlvItem<'_, SignatureContainer>,
    sigc_offset: usize,
) -> Result<(u32, u16), ValidationError> {
    let mut rel_words = SIGC_PREFIX_WORDS;
    for child in TlvData::overlay(sigc.extra).iter::<TlvAny>() {
        let child_words = child.container.as_words().len();
        if child.container.header.tag == PublicKey::TAG {
            if child_words > MAX_PKEY_WORDS {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            let pkey_offset = sigc_offset
                .checked_add(
                    rel_words
                        .checked_mul(4)
                        .ok_or(ValidationError::MalformedTlvStream)?,
                )
                .and_then(|off| u32::try_from(off).ok())
                .ok_or(ValidationError::MalformedTlvStream)?;
            let pkey_words =
                u16::try_from(child_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            return Ok((pkey_offset, pkey_words));
        }
        rel_words = rel_words
            .checked_add(child_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }
    Err(ValidationError::MalformedSignatureContainer)
}

fn expected_sign_leaf_word_len(tag: u32) -> Option<usize> {
    match tag {
        P256Signature::TAG => Some(word_size_of::<P256Signature>()),
        SlhDsaSignature::TAG => Some(word_size_of::<SlhDsaSignature>()),
        MlDsa44Signature::TAG => Some(word_size_of::<MlDsa44Signature>()),
        HybridP256SlhDsaSignature::TAG => Some(word_size_of::<HybridP256SlhDsaSignature>()),
        HybridP256MlDsa44Signature::TAG => Some(word_size_of::<HybridP256MlDsa44Signature>()),
        _ => None,
    }
}

fn validate_oversized_sigc_from_source<S: DescriptorSource + ?Sized>(
    source: &S,
    sigc_offset: usize,
    sigc_hdr: &TlvHeader,
    sigc_words: usize,
    pkey_work: &mut [u32; MAX_PKEY_WORDS],
) -> Result<(u32, u16), ValidationError> {
    check_header_no_padding(sigc_hdr)?;
    if sigc_words < SIGC_PREFIX_WORDS {
        return Err(ValidationError::MalformedTlvStream);
    }

    let mut rel_words = SIGC_PREFIX_WORDS;
    let mut pkey_span: Option<(u32, u16)> = None;
    let mut expected_sign_leaf: Option<(u32, usize)> = None;
    let mut sign_count = 0usize;
    let mut seen_sign = false;

    while rel_words < sigc_words {
        if sigc_words.saturating_sub(rel_words) < 2 {
            return Err(ValidationError::MalformedTlvStream);
        }
        let sub_offset = sigc_offset
            .checked_add(
                rel_words
                    .checked_mul(4)
                    .ok_or(ValidationError::MalformedTlvStream)?,
            )
            .ok_or(ValidationError::MalformedTlvStream)?;
        let sub_hdr = read_header_at(source, sub_offset)?;
        let sub_words = 2usize
            .checked_add(usize::from(sub_hdr.word_len))
            .ok_or(ValidationError::MalformedTlvStream)?;
        if rel_words
            .checked_add(sub_words)
            .is_none_or(|end| end > sigc_words)
        {
            return Err(ValidationError::MalformedTlvStream);
        }

        if sub_hdr.tag == PublicKey::TAG {
            if seen_sign || pkey_span.is_some() {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            check_header_no_padding(&sub_hdr)?;
            if sub_words > MAX_PKEY_WORDS {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            let pkey_slice = pkey_work
                .get_mut(..sub_words)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            source.read_at(sub_offset, pkey_slice.as_mut_bytes())?;
            let root = parse_single_root(pkey_slice.as_bytes())?;
            let pkey = root
                .cast::<PublicKey>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_pkey_item(&pkey)?;
            expected_sign_leaf = match pkey.key_material() {
                Some(PublicKeyKeyMaterial::P256(_)) => {
                    Some((P256Signature::TAG, word_size_of::<P256Signature>()))
                }
                Some(PublicKeyKeyMaterial::Mldsa(_)) => {
                    Some((MlDsa44Signature::TAG, word_size_of::<MlDsa44Signature>()))
                }
                Some(PublicKeyKeyMaterial::HybridP256Mldsa(_)) => Some((
                    HybridP256MlDsa44Signature::TAG,
                    word_size_of::<HybridP256MlDsa44Signature>(),
                )),
                Some(PublicKeyKeyMaterial::Slhdsa(_)) => {
                    Some((SlhDsaSignature::TAG, word_size_of::<SlhDsaSignature>()))
                }
                Some(PublicKeyKeyMaterial::HybridP256Slhdsa(_)) => Some((
                    HybridP256SlhDsaSignature::TAG,
                    word_size_of::<HybridP256SlhDsaSignature>(),
                )),
                _ => return Err(ValidationError::MalformedSignatureContainer),
            };
            let pkey_off_u32 =
                u32::try_from(sub_offset).map_err(|_| ValidationError::MalformedTlvStream)?;
            let pkey_w_u16 =
                u16::try_from(sub_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            pkey_span = Some((pkey_off_u32, pkey_w_u16));
        } else if sub_hdr.tag == Signature::TAG {
            check_header_no_padding(&sub_hdr)?;
            if sign_count > 0 {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            seen_sign = true;
            sign_count = 1;
            if sub_words < SIGN_PREFIX_WORDS.saturating_add(2) {
                return Err(ValidationError::MalformedTlvStream);
            }
            let leaf_offset = sub_offset
                .checked_add(SIGN_PREFIX_WORDS * 4)
                .ok_or(ValidationError::MalformedTlvStream)?;
            let leaf_hdr = read_header_at(source, leaf_offset)?;
            let leaf_words = 2usize
                .checked_add(usize::from(leaf_hdr.word_len))
                .ok_or(ValidationError::MalformedTlvStream)?;
            if SIGN_PREFIX_WORDS.checked_add(leaf_words) != Some(sub_words) {
                return Err(ValidationError::MalformedTlvStream);
            }
            if let Some(known_word_len) = expected_sign_leaf_word_len(leaf_hdr.tag) {
                check_header_no_padding(&leaf_hdr)?;
                if usize::from(leaf_hdr.word_len) != known_word_len {
                    return Err(ValidationError::MalformedTlvStream);
                }
            } else {
                check_source_child_allow_padding(source, leaf_offset, &leaf_hdr, leaf_words)?;
            }
            let Some((exp_tag, exp_word_len)) = expected_sign_leaf else {
                return Err(ValidationError::MalformedSignatureContainer);
            };
            if leaf_hdr.tag != exp_tag || usize::from(leaf_hdr.word_len) != exp_word_len {
                return Err(ValidationError::MalformedSignatureContainer);
            }
        } else {
            check_source_child_allow_padding(source, sub_offset, &sub_hdr, sub_words)?;
        }

        rel_words = rel_words
            .checked_add(sub_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }

    if sign_count != 1 {
        return Err(ValidationError::MalformedSignatureContainer);
    }
    pkey_span.ok_or(ValidationError::MalformedSignatureContainer)
}

fn peek_imgd_in_imgc<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<(usize, usize, usize, usize), ValidationError> {
    let (total_words, total_bytes) = read_imgc_bounds(source, offset)?;
    let imgd_offset = offset
        .checked_add(IMGC_PREFIX_WORDS * 4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    let imgd_hdr = read_header_at(source, imgd_offset)?;
    if imgd_hdr.tag != ImageDescriptor::TAG {
        return Err(classify_non_imgd_first_child(source, offset, total_words));
    }
    check_header_no_padding(&imgd_hdr)?;
    let imgd_words = 2usize
        .checked_add(usize::from(imgd_hdr.word_len))
        .ok_or(ValidationError::MalformedTlvStream)?;
    if IMGC_PREFIX_WORDS
        .checked_add(imgd_words)
        .is_none_or(|end| end > total_words)
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((total_words, total_bytes, imgd_offset, imgd_words))
}

/// Peeks the 8-byte `IMGC` and `IMGD` headers at `offset` in `source` and returns the
/// total word length of the inner `IMGD` (`2 + imgd_hdr.word_len`).
///
/// Host callers use this helper to allocate an exact-sized `imgd_buf` without enforcing a
/// fixed firmware size ceiling.
pub fn peek_streamed_imgd_words<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<usize, ValidationError> {
    let (_, _, _, imgd_words) = peek_imgd_in_imgc(source, offset)?;
    Ok(imgd_words)
}

/// Streams and validates the `IMGC` header and inner `IMGD` at `offset` into `imgd_buf`,
/// returning `(imgd, total_words, imgd_words)`.
pub fn stream_and_validate_imgd_prefix<'a, S, V>(
    source: &S,
    offset: usize,
    validator: &V,
    imgd_buf: &'a mut [u32],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize, usize), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator + ?Sized,
{
    let (total_words, total_bytes, imgd_offset, imgd_words) = peek_imgd_in_imgc(source, offset)?;

    let options = validator.validation_options();
    if !options.has_valid_alignments() {
        return Err(ValidationError::DescriptorRegionMissingOrInvalid);
    }
    let imgd_bytes = imgd_words
        .checked_mul(4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if let Some(max_bytes) = options.max_imgd_bytes
        && imgd_bytes > max_bytes
    {
        return Err(ValidationError::DescriptorTooLarge);
    }
    let imgd_slice = imgd_buf
        .get_mut(..imgd_words)
        .ok_or(ValidationError::DescriptorTooLarge)?;
    source.read_at(imgd_offset, imgd_slice.as_mut_bytes())?;

    let total_bytes_u32 =
        u32::try_from(total_bytes).map_err(|_| ValidationError::MalformedTlvStream)?;
    let imgd =
        validator.parse_and_validate_descriptor(imgd_slice.as_bytes(), Some(total_bytes_u32))?;
    Ok((imgd, total_words, imgd_words))
}

/// Streams and structurally validates an `ImageDescriptorContainer` (`IMGC`) at `offset` in
/// `source` without capping the total `IMGC` container size.
///
/// Reads and validates the inner `IMGD` into `imgd_buf`, then streams and validates every
/// `SIGC` (including oversized `SIGC` entries larger than `work_buf`, provided
/// `work_buf.len() >= MAX_PKEY_WORDS`) and unknown forward-compatible child TLV using
/// `work_buf`, recording validated `SIGC` spans into `out_spans`.
pub fn stream_and_validate_imgc<'a, S, V>(
    source: &S,
    offset: usize,
    validator: &V,
    imgd_buf: &'a mut [u32],
    work_buf: &mut [u32],
    out_spans: &mut [SigcSpan],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator + ?Sized,
{
    let (imgd, total_words, imgd_words) =
        stream_and_validate_imgd_prefix(source, offset, validator, imgd_buf)?;

    let mut sigc_count = 0usize;
    let mut seen_non_imgd = false;
    let mut rel_words = IMGC_PREFIX_WORDS
        .checked_add(imgd_words)
        .ok_or(ValidationError::MalformedTlvStream)?;

    while rel_words < total_words {
        if total_words.saturating_sub(rel_words) < 2 {
            return Err(ValidationError::MalformedTlvStream);
        }
        let child_offset = offset
            .checked_add(
                rel_words
                    .checked_mul(4)
                    .ok_or(ValidationError::MalformedTlvStream)?,
            )
            .ok_or(ValidationError::MalformedTlvStream)?;
        let child_hdr = read_header_at(source, child_offset)?;
        let child_words = 2usize
            .checked_add(usize::from(child_hdr.word_len))
            .ok_or(ValidationError::MalformedTlvStream)?;
        if rel_words
            .checked_add(child_words)
            .is_none_or(|end| end > total_words)
        {
            return Err(ValidationError::MalformedTlvStream);
        }

        if child_hdr.tag == ImageDescriptor::TAG {
            if seen_non_imgd {
                return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
            }
            return Err(ValidationError::DuplicateImageDescriptor);
        } else if child_hdr.tag == SignatureContainer::TAG {
            seen_non_imgd = true;
            check_header_no_padding(&child_hdr)?;
            let slot = out_spans
                .get_mut(sigc_count)
                .ok_or(ValidationError::TooManySignatures)?;
            let (pkey_offset, pkey_words) = if child_words <= work_buf.len() {
                let sigc_slice = work_buf
                    .get_mut(..child_words)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                source.read_at(child_offset, sigc_slice.as_mut_bytes())?;
                let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
                find_pkey_span_in_sigc(&sigc, child_offset)?
            } else {
                let (pkey_work, _) = work_buf
                    .split_first_chunk_mut::<MAX_PKEY_WORDS>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_oversized_sigc_from_source(
                    source,
                    child_offset,
                    &child_hdr,
                    child_words,
                    pkey_work,
                )?
            };
            let sigc_offset_u32 =
                u32::try_from(child_offset).map_err(|_| ValidationError::MalformedTlvStream)?;
            let sigc_words_u16 =
                u16::try_from(child_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            *slot = SigcSpan {
                sigc_offset: sigc_offset_u32,
                sigc_words: sigc_words_u16,
                pkey_offset,
                pkey_words,
            };
            sigc_count = sigc_count
                .checked_add(1)
                .ok_or(ValidationError::TooManySignatures)?;
        } else {
            seen_non_imgd = true;
            check_source_child_allow_padding(source, child_offset, &child_hdr, child_words)?;
        }

        rel_words = rel_words
            .checked_add(child_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }

    if sigc_count == 0 {
        return Err(ValidationError::MissingSignatureContainer);
    }

    Ok((imgd, sigc_count))
}

/// Streams, parses, and structurally validates the `PublicKey` (`PKEY`) described by `span`
/// from `source` into `pkey_buf`.
pub fn read_pkey_from_span<'b, S: DescriptorSource + ?Sized>(
    source: &S,
    span: &SigcSpan,
    pkey_buf: &'b mut [u32; MAX_PKEY_WORDS],
) -> Result<TlvItem<'b, PublicKey>, ValidationError> {
    let words_len = usize::from(span.pkey_words);
    let offset = usize::try_from(span.pkey_offset)
        .map_err(|_| ValidationError::MalformedSignatureContainer)?;
    let slice = pkey_buf
        .get_mut(..words_len)
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    source.read_at(offset, slice.as_mut_bytes())?;
    let root = parse_single_root(slice.as_bytes())?;
    let pkey = root
        .cast::<PublicKey>()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    validate_pkey_item(&pkey)?;
    Ok(pkey)
}

/// Authorizes streamed `sigc_spans` against `krot` (`image_vendor`, `image_family`, `KFIP`,
/// `IDDG`, and `KeyDomain` vs `ImageDomain`), writing authorized candidates (each bound to
/// `SHA-256(PKEY)`) into `out_authorized` and returning
/// `(authorized_count, imgd_digest, legacy_image_family)`.
///
/// When both a `KFIP` entry and an `IDDG` allowlist digest match the same `SIGC`, the
/// `KFIP` key index (`0..N`) is preferred over the `IDDG` sentinel (`u16::MAX`).
#[inline(never)]
pub fn match_krot_spans<S: DescriptorSource + ?Sized>(
    source: &S,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc_spans: &[SigcSpan],
    pkey_buf: &mut [u32; MAX_PKEY_WORDS],
    out_authorized: &mut [AuthorizedSigc],
) -> Result<(usize, [u8; 32], Option<u32>), ValidationError> {
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
    if !constant_time_eq(&krot.data.image_vendor.name, &vers.data.image_vendor.name)
        || !constant_time_eq(&krot.data.image_family.name, &vers.data.image_family.name)
    {
        return Err(ValidationError::VendorOrFamilyMismatch);
    }

    let legacy_image_family = krot.legacy_image_family().map(|lgif| lgif.data.family);
    let imgd_digest = compute_imgd_digest(imgd);
    let iddg_matched = krot.img_descriptor_digest().any(|iddg| {
        iddg.sha2_256()
            .is_some_and(|sh22| constant_time_eq(sh22.data.data.as_bytes(), &imgd_digest))
    });

    let mut authorized_count = 0usize;
    let mut saw_allowed_domain = false;
    let mut saw_krot_matched_disallowed_domain = false;
    let mut saw_any_disallowed_domain = false;
    let mut last_untrusted_domain = KeyDomain::UNSPECIFIED;

    for (sigc_idx, span) in sigc_spans.iter().enumerate() {
        let sigc_idx_u8 = u8::try_from(sigc_idx).map_err(|_| ValidationError::TooManySignatures)?;
        let pkey = read_pkey_from_span(source, span, pkey_buf)?;
        let domain_ok =
            key_domain_matches_image_domain(pkey.data.key_domain, vers.data.image_domain);
        if domain_ok {
            saw_allowed_domain = true;
            last_untrusted_domain = pkey.data.key_domain;
        } else {
            saw_any_disallowed_domain = true;
        }

        let matched_kfip = krot.fingerprint().enumerate().find_map(|(kfip_idx, kfip)| {
            if verify_public_key_matches_fingerprint(&pkey, &kfip) {
                u16::try_from(kfip_idx).ok()
            } else {
                None
            }
        });

        if domain_ok && (matched_kfip.is_some() || iddg_matched) {
            let pkey_sha256 = sha256(pkey.container.as_bytes());
            let slot = out_authorized
                .get_mut(authorized_count)
                .ok_or(ValidationError::TooManySignatures)?;
            *slot = AuthorizedSigc {
                sigc_idx: sigc_idx_u8,
                key_index: matched_kfip.unwrap_or(u16::MAX),
                pkey_sha256,
            };
            authorized_count = authorized_count
                .checked_add(1)
                .ok_or(ValidationError::TooManySignatures)?;
        } else if !domain_ok && (matched_kfip.is_some() || iddg_matched) {
            saw_krot_matched_disallowed_domain = true;
        }
    }

    if authorized_count == 0 {
        if saw_krot_matched_disallowed_domain || (saw_any_disallowed_domain && !saw_allowed_domain)
        {
            return Err(ValidationError::KeyDomainMismatch);
        }
        return Err(ValidationError::UntrustedOrRevokedKey {
            key_domain: last_untrusted_domain,
        });
    }

    Ok((authorized_count, imgd_digest, legacy_image_family))
}

/// Streams each `KROT`-authorized `SIGC` from `source` into `work_buf`, verifies that the
/// re-read `PKEY` matches `auth.pkey_sha256` in constant time (defending against external-bus
/// TOCTOU substitution), and invokes `verifier.verify_signature_container`, returning the
/// first valid `(sigc_idx, key_index, pkey_sha256)`.
///
/// Fails closed immediately with [`ValidationError::FlashReadError`] if a re-read `PKEY`
/// digest mismatches `auth.pkey_sha256`, propagates [`ValidationError::CryptoBackendError`]
/// immediately, skips any authorized `SIGC` larger than `work_buf`, and returns
/// [`ValidationError::InvalidSignature`] if no authorized candidate verifies.
#[inline(never)]
pub fn verify_authorized_sigcs_streaming<S, V>(
    source: &S,
    verifier: &V,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc_spans: &[SigcSpan],
    authorized: &[AuthorizedSigc],
    work_buf: &mut [u32],
) -> Result<(usize, u16, [u8; 32]), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier + ?Sized,
{
    for auth in authorized {
        let sigc_idx = usize::from(auth.sigc_idx);
        let span = sigc_spans
            .get(sigc_idx)
            .ok_or(ValidationError::MalformedSignatureContainer)?;
        let sigc_words_len = usize::from(span.sigc_words);
        let Some(sigc_slice) = work_buf.get_mut(..sigc_words_len) else {
            continue;
        };
        let sigc_offset = usize::try_from(span.sigc_offset)
            .map_err(|_| ValidationError::MalformedSignatureContainer)?;
        source.read_at(sigc_offset, sigc_slice.as_mut_bytes())?;
        let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
        let pkey = sigc
            .public_key()
            .ok_or(ValidationError::MalformedSignatureContainer)?;
        let reread_pkey_sha256 = sha256(pkey.container.as_bytes());
        if !constant_time_eq(&reread_pkey_sha256, &auth.pkey_sha256) {
            return Err(ValidationError::FlashReadError);
        }
        match verifier.verify_signature_container(imgd, &sigc) {
            Ok(()) => return Ok((sigc_idx, auth.key_index, auth.pkey_sha256)),
            Err(e @ ValidationError::CryptoBackendError(_)) => return Err(e),
            Err(_) => {}
        }
    }
    Err(ValidationError::InvalidSignature)
}

/// Authorizes `sigc_spans` against `krot` using caller-supplied `out_authorized` storage
/// and cryptographically verifies the first valid candidate streamed from `source` through
/// `work_buf`.
#[allow(clippy::too_many_arguments)]
pub fn verify_krr_authorized_spans_streaming<S, V>(
    source: &S,
    verifier: &V,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc_spans: &[SigcSpan],
    work_buf: &mut [u32],
    out_authorized: &mut [AuthorizedSigc],
) -> Result<VerifiedSigcInfo, ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier + ?Sized,
{
    let (authorized_count, imgd_digest, legacy_image_family) = {
        let (pkey_buf, _) = work_buf
            .split_first_chunk_mut::<MAX_PKEY_WORDS>()
            .ok_or(ValidationError::MalformedTlvStream)?;
        match_krot_spans(source, krot, imgd, sigc_spans, pkey_buf, out_authorized)?
    };
    let auth_slice = out_authorized
        .get(..authorized_count)
        .ok_or(ValidationError::TooManySignatures)?;
    let (sigc_idx, key_index, pkey_sha256) = verify_authorized_sigcs_streaming(
        source, verifier, imgd, sigc_spans, auth_slice, work_buf,
    )?;
    Ok(VerifiedSigcInfo {
        sigc_idx,
        key_index,
        imgd_digest,
        pkey_sha256,
        legacy_image_family,
    })
}

/// Streams and verifies every `SIGC` in `sigc_spans` via `verifier.verify_signature_container`.
///
/// Requires at least one `SIGC` (returns [`ValidationError::NoValidSignatureFound`] if
/// `sigc_spans` is empty). For oversized `SIGC` entries larger than `work_buf`, validates
/// `PKEY.key_domain` against `VERS.image_domain` before returning
/// [`ValidationError::UnsupportedCryptoAlgorithm`].
pub fn verify_self_consistent_sigcs_streaming<S, V>(
    source: &S,
    verifier: &V,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc_spans: &[SigcSpan],
    work_buf: &mut [u32],
) -> Result<VerifiedSigcInfo, ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier + ?Sized,
{
    if sigc_spans.is_empty() {
        return Err(ValidationError::NoValidSignatureFound);
    }
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
    let mut first_pkey_sha256 = [0u8; 32];
    for (idx, span) in sigc_spans.iter().enumerate() {
        let sigc_words_len = usize::from(span.sigc_words);
        let Some(sigc_slice) = work_buf.get_mut(..sigc_words_len) else {
            if let Some((pkey_buf, _)) = work_buf.split_first_chunk_mut::<MAX_PKEY_WORDS>() {
                let pkey = read_pkey_from_span(source, span, pkey_buf)?;
                if !key_domain_matches_image_domain(pkey.data.key_domain, vers.data.image_domain) {
                    return Err(ValidationError::UntrustedOrRevokedKey {
                        key_domain: pkey.data.key_domain,
                    });
                }
            }
            return Err(ValidationError::UnsupportedCryptoAlgorithm);
        };
        let sigc_offset = usize::try_from(span.sigc_offset)
            .map_err(|_| ValidationError::MalformedSignatureContainer)?;
        source.read_at(sigc_offset, sigc_slice.as_mut_bytes())?;
        let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
        verifier.verify_signature_container(imgd, &sigc)?;
        if idx == 0 {
            let pkey = sigc
                .public_key()
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            first_pkey_sha256 = sha256(pkey.container.as_bytes());
        }
    }
    Ok(VerifiedSigcInfo {
        sigc_idx: 0,
        key_index: u16::MAX,
        imgd_digest: compute_imgd_digest(imgd),
        pkey_sha256: first_pkey_sha256,
        legacy_image_family: None,
    })
}

/// Top-level end-to-end streaming verification orchestrator for an `ImageDescriptorContainer`
/// (`IMGC`) at `offset` in `source`.
///
/// Executes:
/// 1. Structural and semantic streaming validation (`StructureValidator::stream_and_validate_container`)
/// 2. Cryptographic and optional `KROT` policy verification (`DescriptorVerifier::verify_streamed_signatures`)
/// 3. Optional flash region measurement verification (`verify_all_measurements`)
#[allow(clippy::too_many_arguments)]
pub fn verify_descriptor_streaming<'a, S, V, D, H>(
    source: &S,
    offset: usize,
    validator: &V,
    verifier: &D,
    hasher: Option<(&H, MeasurementScope)>,
    imgd_buf: &'a mut [u32],
    work_buf: &mut [u32],
    out_spans: &mut [SigcSpan],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize, VerifiedSigcInfo), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator + ?Sized,
    D: DescriptorVerifier + ?Sized,
    H: RegionHasher + ?Sized,
{
    let (imgd, sigc_count) =
        validator.stream_and_validate_container(source, offset, imgd_buf, work_buf, out_spans)?;
    let spans = out_spans
        .get(..sigc_count)
        .ok_or(ValidationError::TooManySignatures)?;
    let verified = verifier.verify_streamed_signatures(source, &imgd, spans, work_buf)?;
    if let Some((region_hasher, scope)) = hasher {
        verify_all_measurements(&imgd, region_hasher, scope)?;
    }
    Ok((imgd, sigc_count, verified))
}

#[cfg(test)]
mod streaming_scanner_tests {
    use super::*;
    use crate::IMG_DESCRIPTOR_MAGIC;
    use crate::ValidationOptions;
    use crypto_tlv::KeyDomain;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::P256PublicMaterial;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use openprot_tlv::TlvBuilder;

    struct OptsValidator(ValidationOptions);
    impl StructureValidator for OptsValidator {
        fn validation_options(&self) -> ValidationOptions {
            self.0
        }
    }

    fn build_minimal_imgd(buf: &mut [u32], desc_offset: u32) -> &[u8] {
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
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: desc_offset,
            size: 0x4000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        b.finish().into_bytes(buf).unwrap()
    }

    #[test]
    fn test_stream_imgc_ordering_oversized_sigc_and_read_pkey_validation() {
        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x2000),
            flash_size: Some(0x8000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
        };
        let validator = OptsValidator(opts);

        // 1. Unknown TLV before IMGD inside IMGC must be rejected:
        let mut bad_imgc_buf = [0u32; 256];
        bad_imgc_buf[0] = ImageDescriptorContainer::TAG;
        bad_imgc_buf[2] = u32::from_le_bytes(*b"UNKN");
        bad_imgc_buf[3] = 1;
        bad_imgc_buf[4] = 0;
        let imgd_words = <[u32]>::ref_from_bytes(imgd_bytes).unwrap();
        bad_imgc_buf[5..5 + imgd_words.len()].copy_from_slice(imgd_words);
        bad_imgc_buf[1] = (3 + imgd_words.len()) as u32;
        let bad_imgc_len = (2 + 3 + imgd_words.len()) * 4;
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            stream_and_validate_imgc(
                &SliceSource(&bad_imgc_buf.as_bytes()[..bad_imgc_len]),
                0,
                &validator,
                &mut s_imgd,
                &mut s_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 2. Valid IMGC with ML44 SIGC scanned with oversized path (work_buf < SIGC words):
        let mut ml44_imgc_buf = [0u32; 1200];
        let (_, mut mb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_imgc_buf).unwrap();
        mb.add_copy(&imgd_item).unwrap();
        mb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = [0x42u8; 1312];
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<MlDsa44Signature>()?;
                s.mldsa = [0x24u8; 2420];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_bytes = mb.finish().into_bytes(&ml44_imgc_buf).unwrap();
        let src = SliceSource(ml44_bytes);
        assert_eq!(peek_streamed_imgd_words(&src, 0).unwrap(), imgd_words.len());

        // Small work_buf (exactly MAX_PKEY_WORDS) exercises validate_oversized_sigc_from_source:
        let mut small_work = [0u32; MAX_PKEY_WORDS];
        let (parsed_imgd, count) = validator
            .stream_and_validate_container(&src, 0, &mut s_imgd, &mut small_work, &mut s_spans)
            .unwrap();
        assert_eq!(parsed_imgd.data.descriptor_offset, 0x2000);
        assert_eq!(count, 1);

        let mut pk_work = [0u32; MAX_PKEY_WORDS];
        let pkey = read_pkey_from_span(&src, &s_spans[0], &mut pk_work).unwrap();
        assert_eq!(pkey.data.key_domain, KeyDomain::PAYLOAD_PROD);

        // 3. read_pkey_from_span rejects malformed PKEYs via validate_pkey_item:
        // 3a. Non-zero reserved byte on PKEY header:
        let mut bad_hdr_pkey = [0u32; 21];
        bad_hdr_pkey[0] = PublicKey::TAG;
        bad_hdr_pkey[1] = 0x0001_0013; // word_len = 19, reserved = 1
        bad_hdr_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        let bad_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 21,
            pkey_offset: 0,
            pkey_words: 21,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(bad_hdr_pkey.as_bytes()),
                &bad_span,
                &mut pk_work
            )
            .err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );

        // 3b. Valid PKEY header but inner P256PublicMaterial has wrong word_len (15 instead of 16):
        let mut bad_inner_pkey = [0u32; 20];
        bad_inner_pkey[0] = PublicKey::TAG;
        bad_inner_pkey[1] = 18; // 1 (key_domain) + 2 (leaf hdr) + 15 (bad P256 len)
        bad_inner_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        bad_inner_pkey[3] = P256PublicMaterial::TAG;
        bad_inner_pkey[4] = 15;
        let bad_inner_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 20,
            pkey_offset: 0,
            pkey_words: 20,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(bad_inner_pkey.as_bytes()),
                &bad_inner_span,
                &mut pk_work,
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 3c. Valid PKEY header with 2 key material children (violates oneof count == 1):
        let mut two_keys_pkey = [0u32; 39];
        two_keys_pkey[0] = PublicKey::TAG;
        two_keys_pkey[1] = 37; // 1 + 18 + 18
        two_keys_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        two_keys_pkey[3] = P256PublicMaterial::TAG;
        two_keys_pkey[4] = 16;
        two_keys_pkey[21] = P256PublicMaterial::TAG;
        two_keys_pkey[22] = 16;
        let two_keys_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 39,
            pkey_offset: 0,
            pkey_words: 39,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(two_keys_pkey.as_bytes()),
                &two_keys_span,
                &mut pk_work,
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );
    }

    #[test]
    fn test_toctou_pkey_substitution_rejected() {
        use crate::ByteSpan;
        use crate::HashAlgorithm;
        use crate::ImgDescCrypto;
        use crate::verify_imgd_sigc_with_crypto;
        use core::cell::Cell;
        use crypto_tlv::P256Fingerprint;
        use crypto_tlv::Sha2_256Digest;
        use key_rotation_tlv::KeyFingerprint;
        use openprot_fingerprints::FingerprintableKey;
        use openprot_sha256_sw::Sha256;

        struct LocalCrypto;
        impl ImgDescCrypto for LocalCrypto {
            fn ecdsa_p256_verify(
                &self,
                pub_key_x: &[u8; 32],
                pub_key_y: &[u8; 32],
                message: &[u8],
                sig_r: &[u8; 32],
                sig_s: &[u8; 32],
            ) -> Result<bool, ValidationError> {
                let hash = sha256(message);
                let mut h1 = Sha256::new();
                h1.update(pub_key_x);
                h1.update(&hash);
                let mut h2 = Sha256::new();
                h2.update(pub_key_y);
                h2.update(&hash);
                Ok(constant_time_eq(sig_r, &h1.finalize())
                    && constant_time_eq(sig_s, &h2.finalize()))
            }

            fn mldsa44_verify(
                &self,
                _pub_key: &[u8; 1312],
                _signature: &[u8; 2420],
                _message: &[u8],
            ) -> Result<bool, ValidationError> {
                Ok(false)
            }
        }

        struct LocalKrrVerifier<'a>(&'a TlvItem<'a, KeyRotationRecord>);
        impl DescriptorVerifier for LocalKrrVerifier<'_> {
            fn verify_signature_container(
                &self,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                verify_imgd_sigc_with_crypto(&LocalCrypto, imgd, sigc)
            }

            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                source: &S,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc_spans: &[SigcSpan],
                work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
                let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
                verify_krr_authorized_spans_streaming(
                    source, self, self.0, imgd, sigc_spans, work_buf, &mut auth,
                )
            }
        }

        struct UnusedHasher;
        impl RegionHasher for UnusedHasher {
            fn verify_measurement_group<I>(
                &self,
                _group: u32,
                _alg: HashAlgorithm,
                _expected_digest: &[u8],
                _spans: I,
            ) -> Result<(), ValidationError>
            where
                I: Iterator<Item = ByteSpan>,
            {
                Ok(())
            }
        }

        let build_p256_imgc = |buf: &mut [u32],
                               imgd_item: &TlvItem<'_, ImageDescriptor>,
                               imgd_digest: &[u8; 32],
                               x: &[u8; 32],
                               y: &[u8; 32]|
         -> usize {
            let mut h1 = Sha256::new();
            h1.update(x);
            h1.update(imgd_digest);
            let r = h1.finalize();
            let mut h2 = Sha256::new();
            h2.update(y);
            h2.update(imgd_digest);
            let s = h2.finalize();

            let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(buf).unwrap();
            b.add_copy(imgd_item).unwrap();
            b.add_in::<SignatureContainer, _>(|_, sb| {
                sb.add_in::<PublicKey, _>(|pkey, pb| {
                    pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                    let k = pb.add::<P256PublicMaterial>()?;
                    k.x.as_mut_bytes().copy_from_slice(x);
                    k.y.as_mut_bytes().copy_from_slice(y);
                    Ok(())
                })?;
                sb.add_in::<Signature, _>(|_, sigb| {
                    let sig = sigb.add::<P256Signature>()?;
                    sig.r.as_mut_bytes().copy_from_slice(&r);
                    sig.s.as_mut_bytes().copy_from_slice(&s);
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
            b.finish().into_bytes(buf).unwrap().len()
        };

        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let opts = ValidationOptions {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
        };

        let honest_x = [0x11u8; 32];
        let honest_y = [0x22u8; 32];
        let atk_x = [0xEEu8; 32];
        let atk_y = [0xFFu8; 32];

        let mut honest_buf = [0u32; 512];
        let honest_len = build_p256_imgc(
            &mut honest_buf,
            &imgd_item,
            &imgd_digest,
            &honest_x,
            &honest_y,
        );
        let honest_bytes = &honest_buf.as_bytes()[..honest_len];

        let mut attacker_buf = [0u32; 512];
        let attacker_len =
            build_p256_imgc(&mut attacker_buf, &imgd_item, &imgd_digest, &atk_x, &atk_y);
        let attacker_bytes = &attacker_buf.as_bytes()[..attacker_len];
        assert_eq!(honest_bytes.len(), attacker_bytes.len());

        // KROT authorizes ONLY honest_x / honest_y:
        let honest_fp = P256PublicMaterial {
            x: <[u32; 8]>::read_from_bytes(&honest_x).unwrap(),
            y: <[u32; 8]>::read_from_bytes(&honest_y).unwrap(),
        }
        .fingerprint_sha256();
        let mut krot_buf = [0u32; 128];
        let (krot, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_buf).unwrap();
        krot.version = 2;
        krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<P256Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = honest_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_item = TlvData::overlay_bytes(krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        // Honest non-mutating source succeeds and reports exact PKEY SHA-256:
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let honest_source = SliceSource(honest_bytes);
        let (honest_imgd, honest_sigcs) = stream_and_validate_imgc(
            &honest_source,
            0,
            &OptsValidator(opts),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        let span0 = s_spans[0];
        let mut pk_work = [0u32; MAX_PKEY_WORDS];
        let expected_pkey_sha256 = sha256(
            read_pkey_from_span(&honest_source, &span0, &mut pk_work)
                .unwrap()
                .container
                .as_bytes(),
        );
        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        let honest_info = verify_krr_authorized_spans_streaming(
            &honest_source,
            &LocalKrrVerifier(&krot_item),
            &krot_item,
            &honest_imgd,
            &s_spans[..honest_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();
        assert_eq!(honest_info.pkey_sha256, expected_pkey_sha256);

        // Mutating TOCTOU source: serves honest_bytes until Pass 2 PKEY read, then switches to
        // attacker_bytes on the Pass 3 SIGC read:
        struct MutatingToctouSource<'a> {
            honest: &'a [u8],
            attacker: &'a [u8],
            pkey_offset: usize,
            pkey_len: usize,
            sigc_offset: usize,
            sigc_len: usize,
            saw_pkey_read: Cell<bool>,
            swapped_sigc: Cell<bool>,
        }
        impl DescriptorSource for MutatingToctouSource<'_> {
            fn total_len(&self) -> usize {
                self.honest.len()
            }
            fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError> {
                if offset == self.pkey_offset && out.len() == self.pkey_len {
                    self.saw_pkey_read.set(true);
                    return SliceSource(self.honest).read_at(offset, out);
                }
                if self.saw_pkey_read.get()
                    && offset == self.sigc_offset
                    && out.len() == self.sigc_len
                {
                    self.swapped_sigc.set(true);
                    return SliceSource(self.attacker).read_at(offset, out);
                }
                SliceSource(self.honest).read_at(offset, out)
            }
        }

        // 1. Direct verify_krr_authorized_spans_streaming rejects Pass 3 PKEY swap with FlashReadError:
        let toctou_direct = MutatingToctouSource {
            honest: honest_bytes,
            attacker: attacker_bytes,
            pkey_offset: usize::try_from(span0.pkey_offset).unwrap(),
            pkey_len: usize::from(span0.pkey_words) * 4,
            sigc_offset: usize::try_from(span0.sigc_offset).unwrap(),
            sigc_len: usize::from(span0.sigc_words) * 4,
            saw_pkey_read: Cell::new(false),
            swapped_sigc: Cell::new(false),
        };
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &toctou_direct,
                &LocalKrrVerifier(&krot_item),
                &krot_item,
                &honest_imgd,
                &s_spans[..honest_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::FlashReadError)
        );
        assert!(toctou_direct.saw_pkey_read.get());
        assert!(toctou_direct.swapped_sigc.get());

        // 2. Full verify_descriptor_streaming rejects Pass 3 PKEY swap with FlashReadError:
        let toctou_orch = MutatingToctouSource {
            honest: honest_bytes,
            attacker: attacker_bytes,
            pkey_offset: usize::try_from(span0.pkey_offset).unwrap(),
            pkey_len: usize::from(span0.pkey_words) * 4,
            sigc_offset: usize::try_from(span0.sigc_offset).unwrap(),
            sigc_len: usize::from(span0.sigc_words) * 4,
            saw_pkey_read: Cell::new(false),
            swapped_sigc: Cell::new(false),
        };
        let mut orch_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut orch_work = [0u32; SIGC_WORK_WORDS];
        let mut orch_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_descriptor_streaming(
                &toctou_orch,
                0,
                &OptsValidator(opts),
                &LocalKrrVerifier(&krot_item),
                None::<(&UnusedHasher, _)>,
                &mut orch_imgd,
                &mut orch_work,
                &mut orch_spans,
            )
            .err(),
            Some(ValidationError::FlashReadError)
        );
        assert!(toctou_orch.saw_pkey_read.get());
        assert!(toctou_orch.swapped_sigc.get());
    }
}
