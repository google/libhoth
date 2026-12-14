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

use crate::MAX_FIRMWARE_IMGD_SIZE_BYTES;
use crate::StructureValidator;
use crate::ValidationError;
use crate::validator::check_header_no_padding;
use crate::validator::parse_and_validate_sigc;
use crate::validator::parse_single_root;
use crate::validator::validate_pkey_item;
use crypto_tlv::HybridP256MlDsa44Signature;
use crypto_tlv::HybridP256SlhDsaSignature;
use crypto_tlv::MlDsa44Signature;
use crypto_tlv::P256Signature;
use crypto_tlv::PublicKey;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SlhDsaSignature;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorContainer;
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
}
