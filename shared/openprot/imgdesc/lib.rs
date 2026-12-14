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

pub mod streaming;
pub mod validator;

use core::hint::black_box;
use crypto_tlv::KeyDomain;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use crypto_tlv::SignatureExt;
use crypto_tlv::SignatureSignature;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorExt;
use imgdesc_tlv::ImageDomain;
use imgdesc_tlv::MeasurementDigest;
use imgdesc_tlv::MeasurementExt;
use openprot_sha256_sw::sha256;
use openprot_tlv::TlvItem;
use zerocopy::IntoBytes;

pub use streaming::AuthorizedSigc;
pub use streaming::DescriptorSource;
pub use streaming::MAX_FIRMWARE_IMGD_WORDS;
pub use streaming::MAX_PKEY_WORDS;
pub use streaming::MAX_STREAMED_SIGCS;
pub use streaming::SIGC_WORK_WORDS;
pub use streaming::SigcSpan;
pub use streaming::SliceSource;
pub use streaming::VALIDATION_SCRATCH_WORDS;
pub use streaming::VerifiedSigcInfo;
pub use streaming::match_krot_spans;
pub use streaming::peek_streamed_imgd_words;
pub use streaming::read_pkey_from_span;
pub use streaming::stream_and_validate_imgc;
pub use streaming::stream_and_validate_imgd_prefix;
pub use streaming::verify_authorized_sigcs_streaming;
pub use streaming::verify_descriptor_streaming;
pub use streaming::verify_krr_authorized_spans_streaming;
pub use streaming::verify_self_consistent_sigcs_streaming;
pub use validator::cast_exact_leaf;
pub use validator::check_header_allow_padding;
pub use validator::check_header_no_padding;
pub use validator::extract_ascii_name;
pub use validator::for_each_child_exact;
pub use validator::parse_and_validate_imgd;
pub use validator::parse_and_validate_imgd_with_options;
pub use validator::parse_and_validate_krr_root;
pub use validator::parse_and_validate_sigc;
pub use validator::parse_single_root;
pub use validator::validate_imgd_structure;
pub use validator::validate_imgd_structure_with_options;
pub use validator::validate_krot_structure;
pub use validator::validate_meas_item;
pub use validator::validate_pkey_item;
pub use validator::validate_sigc_structure;
pub use validator::validate_sign_item;
pub use validator::validate_vers_item;
pub use validator::validate_vers_item_with_options;

/// Constant-time byte-slice equality comparison.
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Fixed 16-byte identifier for a primary `ImageDescriptor` (`"ImageDescriptor\0"`).
pub const IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"ImageDescriptor\0";

/// Fixed 16-byte identifier for a subordinate `ImageDescriptor` (`"SubImgDescriptor"`).
pub const SUB_IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"SubImgDescriptor";

/// Earl Grey target firmware `IMGD` buffer budget (`2 KiB`, or `512` 32-bit words).
///
/// Enforced today because Earl Grey firmware keeps the full `IMGD` in internal RAM inside the
/// `6 KiB` firmware validation scratch buffer (split into `512` words for `IMGD` plus `1,024`
/// words for the `SIGC`/`KROT` work tail) against SPI flash TOCTOU and passes a contiguous
/// `&[u8]` slice to `ImgDescCrypto`; an incremental `SHAKE256` `mu` API can lift this `2 KiB`
/// ceiling in the future without extra SRAM.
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

/// Supported hash algorithms for `Measurement` (`MEAS`) digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha2_256,
    Sha2_384,
    Sha2_512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

/// Structured validation and verification errors for `ImageDescriptor` 2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    MalformedTlvStream,
    NonZeroReservedOrFlags,
    NonZeroPaddingBytes,
    OutOfOrderOrInterleavedSubTlv,
    MissingImageDescriptor,
    DuplicateImageDescriptor,
    MissingSignatureContainer,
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
    UnsupportedCryptoAlgorithm,
    UntrustedOrRevokedKey {
        key_domain: KeyDomain,
    },
    KeyDomainMismatch,
    VendorOrFamilyMismatch,
    InvalidSignature,
    InvalidEcdsaSignature,
    InvalidMldsaSignature,
    CryptoBackendError(u32),
    NoValidSignatureFound,
    RegionHashMismatch {
        group: u32,
    },
    TooManyRegionsInGroup {
        group: u32,
        count: usize,
    },
    DescriptorTooLarge,
    TooManySignatures,
    FlashReadError,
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
    /// Streams and structurally validates an `IMGC` container at `offset` in `source`,
    /// reading the inner `IMGD` into `imgd_buf` and recording validated `SIGC` spans into
    /// `out_spans`.
    #[inline]
    fn stream_and_validate_container<'a, S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        offset: usize,
        imgd_buf: &'a mut [u32],
        work_buf: &mut [u32],
        out_spans: &mut [SigcSpan],
    ) -> Result<(TlvItem<'a, ImageDescriptor>, usize), ValidationError> {
        stream_and_validate_imgc(source, offset, self, imgd_buf, work_buf, out_spans)
    }
}

/// Cryptographic signature verification provider for `ImageDescriptor` 2.0 (`SIGC`).
///
/// Both methods receive the raw signed message bytes (`message`, for example
/// `imgd.container.as_bytes()`). Each platform implementor derives the ECDSA `SHA-256`
/// digest and FIPS 204 Pure ML-DSA-44 message representative `mu` (or delegates Pure
/// ML-DSA-44 directly to a hardware/software backend).
///
/// # Implementors
/// - Host tooling (`tlvtool`): computes `SHA-256` and FIPS 204 External-`mu`,
///   then verifies via software ECDSA P-256 and ML-DSA-44 implementations.
/// - Target firmware: delegates ECDSA P-256 and ML-DSA-44 verification to the
///   platform's hardware accelerators or embedded crypto services.
pub trait ImgDescCrypto {
    /// Verifies a little-endian ECDSA P-256 signature (`sig_r`, `sig_s`) over `message`
    /// using little-endian public key coordinates (`pub_key_x`, `pub_key_y`).
    ///
    /// Implementors hash `message` with `SHA-256` before ECDSA verification.
    fn ecdsa_p256_verify(
        &self,
        pub_key_x: &[u8; 32],
        pub_key_y: &[u8; 32],
        message: &[u8],
        sig_r: &[u8; 32],
        sig_s: &[u8; 32],
    ) -> Result<bool, ValidationError>;

    /// Verifies a FIPS 204 Pure ML-DSA-44 signature (`signature`) over `message`
    /// using the 1,312-byte public key (`pub_key`).
    ///
    /// Implementors derive External-`mu` (or run Pure ML-DSA-44 verification directly)
    /// over `message`.
    fn mldsa44_verify(
        &self,
        pub_key: &[u8; 1312],
        signature: &[u8; 2420],
        message: &[u8],
    ) -> Result<bool, ValidationError>;
}

/// Computes the 32-byte `SHA-256(IMGD)` digest over the complete `IMGD` TLV container
/// (including its 8-byte `TlvHeader`).
pub fn compute_imgd_digest(imgd: &TlvItem<'_, ImageDescriptor>) -> [u8; 32] {
    sha256(imgd.container.as_bytes())
}

/// Verifies a single `SignatureContainer` (`SIGC`) against the signed TLV container bytes
/// (`signed_bytes`, e.g. `imgd.container.as_bytes()`).
///
/// - For `P256`, delegates `signed_bytes` to [`ImgDescCrypto::ecdsa_p256_verify`].
/// - For `ML44`, delegates `signed_bytes` to [`ImgDescCrypto::mldsa44_verify`].
/// - For `M4P2` (`HybridP256MlDsa44`), verifies ECDSA P-256 first and only invokes
///   [`ImgDescCrypto::mldsa44_verify`] if ECDSA succeeds (2-of-2 hybrid policy).
pub fn verify_sigc_with_crypto<C: ImgDescCrypto + ?Sized>(
    crypto: &C,
    signed_bytes: &[u8],
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    validate_sigc_structure(sigc)?;
    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let sign = sigc
        .signature()
        .ok_or(ValidationError::MalformedSignatureContainer)?;

    match (pkey.key_material(), sign.signature()) {
        (Some(PublicKeyKeyMaterial::P256(pk)), Some(SignatureSignature::P256(sig))) => {
            let x: &[u8; 32] = pk
                .data
                .x
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let y: &[u8; 32] = pk
                .data
                .y
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let r: &[u8; 32] = sig
                .data
                .r
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let s: &[u8; 32] = sig
                .data
                .s
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let ok = crypto.ecdsa_p256_verify(x, y, signed_bytes, r, s)?;
            if !ok {
                return Err(ValidationError::InvalidEcdsaSignature);
            }
            Ok(())
        }
        (Some(PublicKeyKeyMaterial::Mldsa(pk)), Some(SignatureSignature::Mldsa(sig))) => {
            let ok = crypto.mldsa44_verify(&pk.data.mldsa, &sig.data.mldsa, signed_bytes)?;
            if !ok {
                return Err(ValidationError::InvalidMldsaSignature);
            }
            Ok(())
        }
        (
            Some(PublicKeyKeyMaterial::HybridP256Mldsa(pk)),
            Some(SignatureSignature::HybridP256Mldsa(sig)),
        ) => {
            let x: &[u8; 32] = pk
                .data
                .x
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let y: &[u8; 32] = pk
                .data
                .y
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let r: &[u8; 32] = sig
                .data
                .r
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let s: &[u8; 32] = sig
                .data
                .s
                .as_bytes()
                .try_into()
                .map_err(|_| ValidationError::MalformedSignatureContainer)?;
            let ecdsa_ok = crypto.ecdsa_p256_verify(x, y, signed_bytes, r, s)?;
            if !ecdsa_ok {
                return Err(ValidationError::InvalidEcdsaSignature);
            }
            let mldsa_ok = crypto.mldsa44_verify(&pk.data.mldsa, &sig.data.mldsa, signed_bytes)?;
            if !mldsa_ok {
                return Err(ValidationError::InvalidMldsaSignature);
            }
            Ok(())
        }
        _ => Err(ValidationError::UnsupportedCryptoAlgorithm),
    }
}

/// Checks whether a `KeyDomain` in `SIGC.PKEY` or `KROT.KFIP` is compatible with
/// the payload's `ImageDomain` in `IMGD.VERS`.
pub fn key_domain_matches_image_domain(key_domain: KeyDomain, image_domain: ImageDomain) -> bool {
    match image_domain {
        ImageDomain::PROD => matches!(
            key_domain,
            KeyDomain::ROTR | KeyDomain::PAYLOAD_PROD | KeyDomain::BIOS_PROD
        ),
        ImageDomain::DEV => matches!(
            key_domain,
            KeyDomain::ROTR | KeyDomain::PAYLOAD_DEV | KeyDomain::BIOS_DEV
        ),
        ImageDomain::TEST => matches!(key_domain, KeyDomain::PAYLOAD_TEST),
        _ => false,
    }
}

/// Verifies that `sigc`'s embedded `PKEY.key_domain` matches `imgd`'s `VERS.image_domain`
/// and cryptographically verifies `sigc` over `imgd.container.as_bytes()`.
#[inline]
pub fn verify_imgd_sigc_with_crypto<C: ImgDescCrypto + ?Sized>(
    crypto: &C,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    if !key_domain_matches_image_domain(pkey.data.key_domain, vers.data.image_domain) {
        return Err(ValidationError::UntrustedOrRevokedKey {
            key_domain: pkey.data.key_domain,
        });
    }
    verify_sigc_with_crypto(crypto, imgd.container.as_bytes(), sigc)
}

/// Descriptor-verifying trait: abstracts `SIGC` cryptographic verification and `KROT`
/// key-rotation authorization over the `ImageDescriptor` (`IMGD`) TLV container.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `HostDescriptorVerifier` (self-consistent or `--krr` mode)
/// - Earl Grey target firmware: `EarlgreyDescriptorVerifier` (streamed `SIGC` check and sealed `KROT` policy)
pub trait DescriptorVerifier {
    /// Verifies a single `SIGC` signature container against the raw `IMGD` container bytes.
    fn verify_signature_container(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc: &TlvItem<'_, SignatureContainer>,
    ) -> Result<(), ValidationError>;

    /// Evaluates authorization policy (`1-of-N` `SIGC` / `KROT` `KFIP` / `IDDG` or
    /// self-consistent verification) over streamed `sigc_spans` read from `source`.
    fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc_spans: &[SigcSpan],
        work_buf: &mut [u32],
    ) -> Result<VerifiedSigcInfo, ValidationError>;
}

/// Contiguous byte span in flash to be hashed as part of a `measurement_group`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSpan {
    pub offset: u32,
    pub size: u32,
}

/// Controls which measurement groups (`measure_deferred` flag) are hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurementScope {
    /// Verify all `MEAS` groups (default for host tooling `tlvtool imgdesc verify`).
    All,
    /// Verify only immediate boot groups (`measure_deferred == false`).
    BootImmediateOnly,
    /// Verify only post-boot deferred groups (`measure_deferred == true`).
    DeferredOnly,
}

/// Region-measuring trait: abstracts flash reading and multi-span digest verification.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `SliceRegionHasher` (in-memory image slice, SHA-2 and SHA-3)
/// - Earl Grey target firmware: `SpiFlashRegionHasher` (batches spans via `spi_flash_ops`
///   IPC to `task_spidev`, streaming SPI flash reads into the hardware `HMAC` `SHA-256` block)
pub trait RegionHasher {
    /// Hashes `spans` in declaration order with `alg` and checks constant-time equality with `expected_digest`.
    fn verify_measurement_group<I>(
        &self,
        group: u32,
        alg: HashAlgorithm,
        expected_digest: &[u8],
        spans: I,
    ) -> Result<(), ValidationError>
    where
        I: Iterator<Item = ByteSpan>;
}

/// Descriptor-signing trait: signs `IMGD` bytes and emits a detached `SIGC` TLV container.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `LocalSoftwareSigner` and external Cloud KMS / HSM wrappers
/// - Earl Grey target firmware: omitted from firmware builds
pub trait DescriptorSigner {
    /// Signs raw `IMGD` TLV bytes (`imgd_bytes`) and writes a complete `SIGC` TLV (`PKEY` + `SIGN`)
    /// into `out_buf`, returning the number of bytes written.
    fn sign_descriptor(
        &self,
        imgd_bytes: &[u8],
        out_buf: &mut [u8],
    ) -> Result<usize, ValidationError>;
}

/// Returns an iterator of [`ByteSpan`]s for every `REGN` in `imgd` with `write_protect = true`.
pub fn write_protected_spans<'a>(
    imgd: &'a TlvItem<'a, ImageDescriptor>,
) -> impl Iterator<Item = ByteSpan> + 'a {
    imgd.region().filter_map(|r| {
        if r.data.flags.write_protect() {
            Some(ByteSpan {
                offset: r.data.offset,
                size: r.data.size,
            })
        } else {
            None
        }
    })
}

/// Verifies `MEAS` groups in `imgd` according to `scope` (`All`, `BootImmediateOnly`, or
/// `DeferredOnly`), feeding each group's measured `REGN` spans in the exact order they appear
/// in `imgd.region()`.
pub fn verify_all_measurements<H: RegionHasher + ?Sized>(
    imgd: &TlvItem<'_, ImageDescriptor>,
    hasher: &H,
    scope: MeasurementScope,
) -> Result<(), ValidationError> {
    for meas in imgd.measurement() {
        let group = meas.data.measurement_group;
        let is_deferred = imgd
            .region()
            .find(|r| r.data.flags.measure() && r.data.measurement_group == group)
            .is_some_and(|r| r.data.flags.measure_deferred());

        if (scope == MeasurementScope::BootImmediateOnly && is_deferred)
            || (scope == MeasurementScope::DeferredOnly && !is_deferred)
        {
            continue;
        }

        let (alg, expected_bytes): (HashAlgorithm, &[u8]) = match meas
            .digest()
            .ok_or(ValidationError::MissingMeasurementDigest { group })?
        {
            MeasurementDigest::Sha2256(d) => (HashAlgorithm::Sha2_256, d.data.data.as_bytes()),
            MeasurementDigest::Sha2384(d) => (HashAlgorithm::Sha2_384, d.data.data.as_bytes()),
            MeasurementDigest::Sha2512(d) => (HashAlgorithm::Sha2_512, d.data.data.as_bytes()),
            MeasurementDigest::Sha3256(d) => (HashAlgorithm::Sha3_256, d.data.data.as_bytes()),
            MeasurementDigest::Sha3384(d) => (HashAlgorithm::Sha3_384, d.data.data.as_bytes()),
            MeasurementDigest::Sha3512(d) => (HashAlgorithm::Sha3_512, d.data.data.as_bytes()),
        };

        let spans = imgd.region().filter_map(move |r| {
            if r.data.flags.measure() && r.data.measurement_group == group {
                Some(ByteSpan {
                    offset: r.data.offset,
                    size: r.data.size,
                })
            } else {
                None
            }
        });

        hasher.verify_measurement_group(group, alg, expected_bytes, spans)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_mock_mldsa44 {
    use crate::constant_time_eq;
    use openprot_sha256_sw::Sha256;
    use openprot_sha256_sw::sha256;

    pub(crate) const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
    pub(crate) const MLDSA44_SIGNATURE_BYTES: usize = 2420;

    fn expand_sha256_stream(domain: &[u8], seed: &[u8], out: &mut [u8]) {
        for (idx, chunk) in out.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(domain);
            h.update(seed);
            h.update(&(idx as u32).to_le_bytes());
            let block = h.finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    pub(crate) fn mock_mldsa44_pub_from_seed(seed: &[u8; 32]) -> [u8; MLDSA44_PUBLIC_KEY_BYTES] {
        let mut pk = [0u8; MLDSA44_PUBLIC_KEY_BYTES];
        expand_sha256_stream(b"MOCK-MLDSA44-PK", seed, &mut pk);
        pk
    }

    pub(crate) fn mock_mldsa44_sign(
        pub_key: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
        message: &[u8],
    ) -> [u8; MLDSA44_SIGNATURE_BYTES] {
        let msg_hash = sha256(message);
        let mut tag_h = Sha256::new();
        tag_h.update(b"MOCK-MLDSA44-SIG");
        tag_h.update(pub_key);
        tag_h.update(&msg_hash);
        let tag = tag_h.finalize();

        let mut sig = [0u8; MLDSA44_SIGNATURE_BYTES];
        expand_sha256_stream(b"MOCK-MLDSA44-BLK", &tag, &mut sig);
        sig
    }

    pub(crate) fn mock_mldsa44_verify(
        pub_key: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
        signature: &[u8; MLDSA44_SIGNATURE_BYTES],
        message: &[u8],
    ) -> bool {
        let expected = mock_mldsa44_sign(pub_key, message);
        constant_time_eq(signature, &expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mock_mldsa44::MLDSA44_PUBLIC_KEY_BYTES;
    use crate::test_mock_mldsa44::mock_mldsa44_pub_from_seed;
    use crate::test_mock_mldsa44::mock_mldsa44_sign;
    use crate::test_mock_mldsa44::mock_mldsa44_verify;
    use crypto_tlv::HybridP256MlDsa44Fingerprint;
    use crypto_tlv::HybridP256MlDsa44PublicMaterial;
    use crypto_tlv::HybridP256MlDsa44Signature;
    use crypto_tlv::MlDsa44Fingerprint;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256Fingerprint;
    use crypto_tlv::P256PublicMaterial;
    use crypto_tlv::P256Signature;
    use crypto_tlv::PublicKey;
    use crypto_tlv::Sha2_256Digest;
    use crypto_tlv::Signature;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDescriptorContainer;
    use imgdesc_tlv::ImageDescriptorContainerExt;
    use imgdesc_tlv::ImageVersion;
    use imgdesc_tlv::Measurement;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use imgdesc_tlv::Timestamp;
    use key_rotation_tlv::Descriptor as KeyRotationRecord;
    use key_rotation_tlv::ImgDescriptorDigest;
    use key_rotation_tlv::KeyFingerprint;
    use openprot_fingerprints::FingerprintableKey;
    use openprot_sha256_sw::Sha256;
    use openprot_tlv::TlvAny;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;
    use openprot_tlv::TlvObject;
    use zerocopy::FromBytes;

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

    struct MockCrypto;

    impl ImgDescCrypto for MockCrypto {
        fn ecdsa_p256_verify(
            &self,
            pub_key_x: &[u8; 32],
            pub_key_y: &[u8; 32],
            message: &[u8],
            sig_r: &[u8; 32],
            sig_s: &[u8; 32],
        ) -> Result<bool, ValidationError> {
            let hash = sha256(message);
            // Deterministic test relationship: sig_r == SHA256(x || hash), sig_s == SHA256(y || hash)
            let mut h1 = Sha256::new();
            h1.update(pub_key_x);
            h1.update(&hash);
            let exp_r = h1.finalize();

            let mut h2 = Sha256::new();
            h2.update(pub_key_y);
            h2.update(&hash);
            let exp_s = h2.finalize();

            Ok(constant_time_eq(sig_r, &exp_r) && constant_time_eq(sig_s, &exp_s))
        }

        fn mldsa44_verify(
            &self,
            pub_key: &[u8; 1312],
            signature: &[u8; 2420],
            message: &[u8],
        ) -> Result<bool, ValidationError> {
            Ok(mock_mldsa44_verify(pub_key, signature, message))
        }
    }

    fn mock_ecdsa_sign(x: &[u8; 32], y: &[u8; 32], hash: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut h1 = Sha256::new();
        h1.update(x);
        h1.update(hash);
        let r = h1.finalize();

        let mut h2 = Sha256::new();
        h2.update(y);
        h2.update(hash);
        let s = h2.finalize();
        (r, s)
    }

    struct SelfVerifier;

    impl DescriptorVerifier for SelfVerifier {
        fn verify_signature_container(
            &self,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc: &TlvItem<'_, SignatureContainer>,
        ) -> Result<(), ValidationError> {
            verify_imgd_sigc_with_crypto(&MockCrypto, imgd, sigc)
        }

        fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
            &self,
            source: &S,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc_spans: &[SigcSpan],
            work_buf: &mut [u32],
        ) -> Result<VerifiedSigcInfo, ValidationError> {
            verify_self_consistent_sigcs_streaming(source, self, imgd, sigc_spans, work_buf)
        }
    }

    struct KrrVerifier<'a>(&'a TlvItem<'a, KeyRotationRecord>);

    impl DescriptorVerifier for KrrVerifier<'_> {
        fn verify_signature_container(
            &self,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc: &TlvItem<'_, SignatureContainer>,
        ) -> Result<(), ValidationError> {
            verify_imgd_sigc_with_crypto(&MockCrypto, imgd, sigc)
        }

        fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
            &self,
            source: &S,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc_spans: &[SigcSpan],
            work_buf: &mut [u32],
        ) -> Result<VerifiedSigcInfo, ValidationError> {
            let mut authorized = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
            verify_krr_authorized_spans_streaming(
                source,
                self,
                self.0,
                imgd,
                sigc_spans,
                work_buf,
                &mut authorized,
            )
        }
    }

    struct SliceHasher<'a>(&'a [u8]);

    impl<'a> RegionHasher for SliceHasher<'a> {
        fn verify_measurement_group<I>(
            &self,
            group: u32,
            alg: HashAlgorithm,
            expected_digest: &[u8],
            spans: I,
        ) -> Result<(), ValidationError>
        where
            I: Iterator<Item = ByteSpan>,
        {
            if alg != HashAlgorithm::Sha2_256 {
                return Err(ValidationError::UnsupportedCryptoAlgorithm);
            }
            let mut hasher = Sha256::new();
            for span in spans {
                let start = span.offset as usize;
                let end = start + span.size as usize;
                let slice = self
                    .0
                    .get(start..end)
                    .ok_or(ValidationError::FlashReadError)?;
                hasher.update(slice);
            }
            let digest = hasher.finalize();
            if constant_time_eq(&digest, expected_digest) {
                Ok(())
            } else {
                Err(ValidationError::RegionHashMismatch { group })
            }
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

    fn wrap_imgc_p256<'a>(
        buf: &'a mut [u32],
        imgd_bytes: &[u8],
        pk_x: &[u8; 32],
        pk_y: &[u8; 32],
        key_domain: KeyDomain,
    ) -> &'a [u8] {
        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();
        let digest = compute_imgd_digest(&imgd_item);
        let (r, s) = mock_ecdsa_sign(pk_x, pk_y, &digest);

        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = key_domain;
                let k = pb.add::<P256PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(pk_x);
                k.y.as_mut_bytes().copy_from_slice(pk_y);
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
            (HybridP256MlDsa44Signature::TAG, 344u16), // PKEY size instead of SIGN (621 words)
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
                k.mldsa = [0x42u8; MLDSA44_PUBLIC_KEY_BYTES];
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

    #[test]
    fn test_granular_signature_errors_and_verify_imgd_sigc() {
        // 1. Full (ImageDomain x KeyDomain) compatibility matrix:
        let all_key_domains = [
            KeyDomain::UNSPECIFIED,
            KeyDomain::PAYLOAD_PROD,
            KeyDomain::PAYLOAD_DEV,
            KeyDomain::PAYLOAD_TEST,
            KeyDomain::ROTR,
            KeyDomain::BIOS_PROD,
            KeyDomain::BIOS_DEV,
        ];
        for kd in all_key_domains {
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::PROD),
                matches!(
                    kd,
                    KeyDomain::ROTR | KeyDomain::PAYLOAD_PROD | KeyDomain::BIOS_PROD
                ),
                "PROD x {kd:?}"
            );
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::DEV),
                matches!(
                    kd,
                    KeyDomain::ROTR | KeyDomain::PAYLOAD_DEV | KeyDomain::BIOS_DEV
                ),
                "DEV x {kd:?}"
            );
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::TEST),
                kd == KeyDomain::PAYLOAD_TEST,
                "TEST x {kd:?}"
            );
            assert!(
                !key_domain_matches_image_domain(kd, ImageDomain::UNSPECIFIED),
                "UNSPECIFIED x {kd:?}"
            );
        }

        // 2. Hybrid M4P2 happy path + granular errors (InvalidEcdsaSignature, InvalidMldsaSignature, CryptoBackendError):
        let seed = [0x55u8; 32];
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let pk_x = [0x11u8; 32];
        let pk_y = [0x22u8; 32];
        let msg = b"test signed payload";
        let digest = sha256(msg);
        let (r, s) = mock_ecdsa_sign(&pk_x, &pk_y, &digest);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, msg);

        let build_hybrid_sigc = |buf: &mut [u32], bad_ecdsa: bool, bad_mldsa: bool| -> usize {
            let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(buf).unwrap();
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::ROTR;
                let k = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(&pk_x);
                k.y.as_mut_bytes().copy_from_slice(&pk_y);
                k.mldsa = mldsa_pk;
                Ok(())
            })
            .unwrap();
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<HybridP256MlDsa44Signature>()?;
                let mut r_mod = r;
                if bad_ecdsa {
                    r_mod[0] ^= 0xFF;
                }
                sig.r.as_mut_bytes().copy_from_slice(&r_mod);
                sig.s.as_mut_bytes().copy_from_slice(&s);
                let mut mldsa_mod = mldsa_sig;
                if bad_mldsa {
                    mldsa_mod[0] ^= 0xFF;
                }
                sig.mldsa = mldsa_mod;
                Ok(())
            })
            .unwrap();
            sb.finish().into_bytes(buf).unwrap().len()
        };

        let mut good_buf = [0u32; 1500];
        let good_len = build_hybrid_sigc(&mut good_buf, false, false);
        let good_sigc = TlvData::overlay_bytes(&good_buf.as_bytes()[..good_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        verify_sigc_with_crypto(&MockCrypto, msg, &good_sigc).unwrap();

        let mut sigc_buf = [0u32; 1500];
        let bad_ecdsa_len = build_hybrid_sigc(&mut sigc_buf, true, false);
        let bad_ecdsa_sigc = TlvData::overlay_bytes(&sigc_buf.as_bytes()[..bad_ecdsa_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        assert_eq!(
            verify_sigc_with_crypto(&MockCrypto, msg, &bad_ecdsa_sigc),
            Err(ValidationError::InvalidEcdsaSignature)
        );

        let mut sigc_buf2 = [0u32; 1500];
        let bad_mldsa_len = build_hybrid_sigc(&mut sigc_buf2, false, true);
        let bad_mldsa_sigc = TlvData::overlay_bytes(&sigc_buf2.as_bytes()[..bad_mldsa_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        assert_eq!(
            verify_sigc_with_crypto(&MockCrypto, msg, &bad_mldsa_sigc),
            Err(ValidationError::InvalidMldsaSignature)
        );

        struct FailingBackendCrypto;
        impl ImgDescCrypto for FailingBackendCrypto {
            fn ecdsa_p256_verify(
                &self,
                _pub_key_x: &[u8; 32],
                _pub_key_y: &[u8; 32],
                _message: &[u8],
                _sig_r: &[u8; 32],
                _sig_s: &[u8; 32],
            ) -> Result<bool, ValidationError> {
                Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
            }
            fn mldsa44_verify(
                &self,
                _pub_key: &[u8; 1312],
                _signature: &[u8; 2420],
                _message: &[u8],
            ) -> Result<bool, ValidationError> {
                Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
            }
        }
        assert_eq!(
            verify_sigc_with_crypto(&FailingBackendCrypto, msg, &bad_mldsa_sigc),
            Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
        );

        // 3. verify_imgd_sigc_with_crypto (including ?Sized &dyn ImgDescCrypto and wrong key_domain):
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let imgd = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();

        let prod_pk_x = [0x33u8; 32];
        let prod_pk_y = [0x44u8; 32];
        let mut prod_imgc_buf = [0u32; 512];
        let prod_imgc_bytes = wrap_imgc_p256(
            &mut prod_imgc_buf,
            imgd_bytes,
            &prod_pk_x,
            &prod_pk_y,
            KeyDomain::PAYLOAD_PROD,
        );
        let prod_imgc = TlvData::overlay_bytes(prod_imgc_bytes)
            .unwrap()
            .iter::<ImageDescriptorContainer>()
            .next()
            .unwrap();
        let prod_sigc = prod_imgc.signature().next().unwrap();

        let dyn_crypto: &dyn ImgDescCrypto = &MockCrypto;
        verify_imgd_sigc_with_crypto(dyn_crypto, &imgd, &prod_sigc).unwrap();

        let mut dev_imgc_buf = [0u32; 512];
        let dev_imgc_bytes = wrap_imgc_p256(
            &mut dev_imgc_buf,
            imgd_bytes,
            &prod_pk_x,
            &prod_pk_y,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_imgc = TlvData::overlay_bytes(dev_imgc_bytes)
            .unwrap()
            .iter::<ImageDescriptorContainer>()
            .next()
            .unwrap();
        let dev_sigc = dev_imgc.signature().next().unwrap();
        assert_eq!(
            verify_imgd_sigc_with_crypto(dyn_crypto, &imgd, &dev_sigc),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_DEV,
            })
        );
    }

    #[test]
    fn test_deferred_only_measurements_and_write_protected_spans() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let imgd = validator
            .parse_and_validate_descriptor(imgd_bytes, None)
            .unwrap();

        // 1. write_protected_spans yields only REGNs with write_protect = true in order:
        let mut wp_iter = write_protected_spans(&imgd);
        assert_eq!(
            wp_iter.next(),
            Some(ByteSpan {
                offset: 0x0000,
                size: 0x2000,
            })
        );
        assert_eq!(
            wp_iter.next(),
            Some(ByteSpan {
                offset: 0x2000,
                size: 0x2000,
            })
        );
        assert_eq!(wp_iter.next(), None);

        // 2. MeasurementScope::DeferredOnly skips immediate group 1 and checks deferred group 2:
        // Corrupt immediate boot region (group 1) -> DeferredOnly succeeds, BootImmediateOnly fails:
        flash[0x0000] ^= 0xFF;
        let hasher_bad_boot = SliceHasher(&flash);
        verify_all_measurements(&imgd, &hasher_bad_boot, MeasurementScope::DeferredOnly).unwrap();
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_bad_boot, MeasurementScope::BootImmediateOnly),
            Err(ValidationError::RegionHashMismatch { group: 1 })
        );

        // Restore boot region and corrupt deferred region (group 2) -> DeferredOnly fails, BootImmediateOnly succeeds:
        flash[0x0000] ^= 0xFF;
        flash[0x4000] ^= 0xFF;
        let hasher_bad_deferred = SliceHasher(&flash);
        verify_all_measurements(
            &imgd,
            &hasher_bad_deferred,
            MeasurementScope::BootImmediateOnly,
        )
        .unwrap();
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_bad_deferred, MeasurementScope::DeferredOnly),
            Err(ValidationError::RegionHashMismatch { group: 2 })
        );
    }

    #[test]
    fn test_happy_path_p256_mldsa44_and_hybrid_m4p2() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let pk_x = [0x33u8; 32];
        let pk_y = [0x44u8; 32];

        // 1. P256 IMGC:
        let mut imgc_buf = [0u32; 512];
        let imgc_bytes = wrap_imgc_p256(
            &mut imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_PROD,
        );
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let hasher = SliceHasher(&flash);
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        verify_descriptor_streaming(
            &SliceSource(imgc_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::All)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        // 2. ML44 + Hybrid M4P2 over raw IMGD bytes (for ML-DSA-44) and SHA-256(IMGD) (for P-256):
        let seed = [0x77u8; 32];
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);

        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);

        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let (r, s) = mock_ecdsa_sign(&pk_x, &pk_y, &imgd_digest);

        let mut hybrid_buf = [0u32; 2048];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut hybrid_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        // SIGC #1: Pure ML44
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<MlDsa44Signature>()?;
                sig.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_bytes = b.finish().into_bytes(&hybrid_buf).unwrap();
        verify_descriptor_streaming(
            &SliceSource(ml44_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::All)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        // SIGC #2: Hybrid M4P2
        let mut m4p2_buf = [0u32; 2048];
        let (_, mut b2) = TlvBuilder::new::<ImageDescriptorContainer>(&mut m4p2_buf).unwrap();
        b2.add_copy(&imgd_item).unwrap();
        b2.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(&pk_x);
                k.y.as_mut_bytes().copy_from_slice(&pk_y);
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<HybridP256MlDsa44Signature>()?;
                sig.r.as_mut_bytes().copy_from_slice(&r);
                sig.s.as_mut_bytes().copy_from_slice(&s);
                sig.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let m4p2_bytes = b2.finish().into_bytes(&m4p2_buf).unwrap();
        verify_descriptor_streaming(
            &SliceSource(m4p2_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::All)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
    }

    #[test]
    fn test_krot_kfip_tag_overloading_and_self_consistent_streaming() {
        // 1. Overloaded tags P256, ML44, M4P2 under KFIP inside KROT carrying raw key words (no digest sub-TLV):
        for tag in [
            P256Fingerprint::TAG,
            MlDsa44Fingerprint::TAG,
            HybridP256MlDsa44Fingerprint::TAG,
        ] {
            let mut buf = [0u32; 40];
            // KROT fixed struct is 5 words (version + vendor[8] + family[8]).
            let kfip_words = 1 + 2 + 16; // key_domain + alg hdr + 16 raw zero words (invalid child stream!)
            buf[0] = KeyRotationRecord::TAG;
            buf[1] = 5 + 2 + kfip_words;
            buf[2] = 2; // version
            buf[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
            buf[5..7].as_mut_bytes().copy_from_slice(b"FAM1\0\0\0\0");
            buf[7] = KeyFingerprint::TAG;
            buf[8] = kfip_words;
            buf[9] = KeyDomain::PAYLOAD_PROD.0;
            buf[10] = tag;
            buf[11] = 16; // raw 16 zero words -> zero-length inner child header fails!
            let total_words = 2 + (buf[1] as usize);
            let krot = TlvData::overlay(&buf[..total_words])
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
            assert_eq!(
                validate_krot_structure(&krot),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 2. verify_self_consistent_sigcs_streaming (valid, wrong-domain, and empty SIGC rejection):
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let pk_x = [0x33u8; 32];
        let pk_y = [0x44u8; 32];

        let mut prod_imgc_buf = [0u32; 512];
        let prod_imgc_bytes = wrap_imgc_p256(
            &mut prod_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_PROD,
        );
        let prod_source = SliceSource(prod_imgc_bytes);
        let mut prod_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut work_buf = [0u32; SIGC_WORK_WORDS];
        let mut prod_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (prod_imgd, prod_sigcs) = stream_and_validate_imgc(
            &prod_source,
            0,
            &validator,
            &mut prod_imgd_buf,
            &mut work_buf,
            &mut prod_spans,
        )
        .unwrap();
        verify_self_consistent_sigcs_streaming(
            &prod_source,
            &SelfVerifier,
            &prod_imgd,
            &prod_spans[..prod_sigcs],
            &mut work_buf,
        )
        .unwrap();

        let mut dev_imgc_buf = [0u32; 512];
        let dev_imgc_bytes = wrap_imgc_p256(
            &mut dev_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_source = SliceSource(dev_imgc_bytes);
        let mut dev_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut dev_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (dev_imgd, dev_sigcs) = stream_and_validate_imgc(
            &dev_source,
            0,
            &validator,
            &mut dev_imgd_buf,
            &mut work_buf,
            &mut dev_spans,
        )
        .unwrap();
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &dev_source,
                &SelfVerifier,
                &dev_imgd,
                &dev_spans[..dev_sigcs],
                &mut work_buf,
            ),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_DEV,
            })
        );

        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &prod_source,
                &SelfVerifier,
                &prod_imgd,
                &[],
                &mut work_buf,
            ),
            Err(ValidationError::NoValidSignatureFound)
        );
    }

    #[test]
    fn test_krr_kfip_and_iddg_authorization_and_tamper_detection() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let pk_x = [0x33u8; 32];
        let pk_y = [0x44u8; 32];

        let mut imgc_buf = [0u32; 512];
        let imgc_bytes = wrap_imgc_p256(
            &mut imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_PROD,
        );
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let source = SliceSource(imgc_bytes);
        let (imgd, sigc_count) = stream_and_validate_imgc(
            &source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd);

        // Build KROT authorizing pk_x/pk_y via KFIP:
        let ecdsa_pk = P256PublicMaterial {
            x: <[u32; 8]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 8]>::read_from_bytes(&pk_y).unwrap(),
        };
        let kfip_hash = ecdsa_pk.fingerprint_sha256();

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
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = kfip_hash;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_data = TlvData::overlay_bytes(krot_bytes).unwrap();
        let krot_item = krot_data.iter::<KeyRotationRecord>().next().unwrap();
        parse_and_validate_krr_root(krot_bytes).unwrap();

        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        verify_krr_authorized_spans_streaming(
            &source,
            &KrrVerifier(&krot_item),
            &krot_item,
            &imgd,
            &s_spans[..sigc_count],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // Unauthorized KROT (different key fingerprint):
        let mut bad_krot_buf = [0u32; 128];
        let (bad_krot, mut bkb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_krot_buf).unwrap();
        bad_krot.version = 2;
        bad_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        bad_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        bkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<P256Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = [0x99u8; 32];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_krot_bytes = bkb.finish().into_bytes(&bad_krot_buf).unwrap();
        let bad_krot_data = TlvData::overlay_bytes(bad_krot_bytes).unwrap();
        let bad_krot_item = bad_krot_data.iter::<KeyRotationRecord>().next().unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &source,
                &KrrVerifier(&bad_krot_item),
                &bad_krot_item,
                &imgd,
                &s_spans[..sigc_count],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_PROD
            })
        );

        // Authorized via IDDG (ImgDescriptorDigest) even without matching KFIP:
        let mut iddg_krot_buf = [0u32; 128];
        let (iddg_krot, mut ikb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut iddg_krot_buf).unwrap();
        iddg_krot.version = 2;
        iddg_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        iddg_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        ikb.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            let d = idb.add::<Sha2_256Digest>()?;
            d.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let iddg_krot_bytes = ikb.finish().into_bytes(&iddg_krot_buf).unwrap();
        let iddg_krot_data = TlvData::overlay_bytes(iddg_krot_bytes).unwrap();
        let iddg_krot_item = iddg_krot_data.iter::<KeyRotationRecord>().next().unwrap();
        verify_krr_authorized_spans_streaming(
            &source,
            &KrrVerifier(&iddg_krot_item),
            &iddg_krot_item,
            &imgd,
            &s_spans[..sigc_count],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // IDDG-pinned PROD descriptor signed with PAYLOAD_DEV key must fail KeyDomainMismatch:
        let mut dev_imgc_buf = [0u32; 512];
        let dev_imgc_bytes = wrap_imgc_p256(
            &mut dev_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_source = SliceSource(dev_imgc_bytes);
        let mut dev_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut dev_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (dev_imgd, dev_sigcs) = stream_and_validate_imgc(
            &dev_source,
            0,
            &validator,
            &mut dev_imgd_buf,
            &mut s_work_buf,
            &mut dev_spans,
        )
        .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &dev_source,
                &KrrVerifier(&iddg_krot_item),
                &iddg_krot_item,
                &dev_imgd,
                &dev_spans[..dev_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // Corrupt deferred region in flash: BootImmediateOnly succeeds, All fails!
        flash[0x4000] ^= 0x01;
        let hasher = SliceHasher(&flash);
        verify_all_measurements(&imgd, &hasher, MeasurementScope::BootImmediateOnly).unwrap();
        assert_eq!(
            verify_all_measurements(&imgd, &hasher, MeasurementScope::All),
            Err(ValidationError::RegionHashMismatch { group: 2 })
        );
    }

    #[test]
    fn test_krr_kfip_only_m4p2_ml44_fallback_and_vendor_mismatch() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];

        // 1. Single-bit flip in IMGD inside signed IMGC fails signature verification:
        let pk_x = [0x33u8; 32];
        let pk_y = [0x44u8; 32];
        let mut p256_imgc_buf = [0u32; 512];
        let p256_imgc_len = wrap_imgc_p256(
            &mut p256_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            KeyDomain::PAYLOAD_PROD,
        )
        .len();
        // Flip bit 0 of security_version inside the embedded IMGD (still structurally valid!):
        let mut flipped = [0u32; 512];
        flipped[..p256_imgc_len / 4].copy_from_slice(&p256_imgc_buf[..p256_imgc_len / 4]);
        // IMGC hdr (2w) + IMGD hdr (2w) + IMGD fixed (5w) + VERS hdr (2w) => security_version at word 11
        flipped[11] ^= 1;
        let flipped_source = SliceSource(&flipped.as_bytes()[..p256_imgc_len]);
        let (flipped_imgd, flipped_sigcs) = stream_and_validate_imgc(
            &flipped_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &flipped_source,
                &SelfVerifier,
                &flipped_imgd,
                &s_spans[..flipped_sigcs],
                &mut s_work_buf,
            ),
            Err(ValidationError::InvalidEcdsaSignature)
        );

        // 2. True ML44 KFIP-only KRR (NO IDDG):
        let seed = [0x88u8; 32];
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);

        let mut ml44_imgc_buf = [0u32; 2048];
        let (_, mut mb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_imgc_buf).unwrap();
        mb.add_copy(&imgd_item).unwrap();
        mb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<MlDsa44Signature>()?;
                s.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_imgc_bytes = mb.finish().into_bytes(&ml44_imgc_buf).unwrap();
        let ml44_source = SliceSource(ml44_imgc_bytes);
        let (ml44_imgd, ml44_sigcs) = stream_and_validate_imgc(
            &ml44_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        let ml44_fp = MlDsa44PublicMaterial { mldsa: mldsa_pk }.fingerprint_sha256();
        let mut ml44_krot_buf = [0u32; 128];
        let (ml44_krot, mut mkb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut ml44_krot_buf).unwrap();
        ml44_krot.version = 2;
        ml44_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ml44_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        mkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = ml44_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_krot_bytes = mkb.finish().into_bytes(&ml44_krot_buf).unwrap();
        let ml44_krot_item = TlvData::overlay_bytes(ml44_krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        verify_krr_authorized_spans_streaming(
            &ml44_source,
            &KrrVerifier(&ml44_krot_item),
            &ml44_krot_item,
            &ml44_imgd,
            &s_spans[..ml44_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // 3. True M4P2 KFIP-only KRR (NO IDDG) + 1-of-N fallback (1st SIGC rotated out, 2nd SIGC authorized):
        let (r1, s1) = mock_ecdsa_sign(&[0x11u8; 32], &[0x22u8; 32], &imgd_digest);
        let (r2, s2) = mock_ecdsa_sign(&pk_x, &pk_y, &imgd_digest);
        let mut multi_buf = [0u32; 3072];
        let (_, mut multb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut multi_buf).unwrap();
        multb.add_copy(&imgd_item).unwrap();
        // SIGC #1: rotated-out P256 key (not in KROT)
        multb
            .add_in::<SignatureContainer, _>(|_, sb| {
                sb.add_in::<PublicKey, _>(|pkey, pb| {
                    pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                    let k = pb.add::<P256PublicMaterial>()?;
                    k.x.as_mut_bytes().copy_from_slice(&[0x11u8; 32]);
                    k.y.as_mut_bytes().copy_from_slice(&[0x22u8; 32]);
                    Ok(())
                })?;
                sb.add_in::<Signature, _>(|_, sigb| {
                    let s = sigb.add::<P256Signature>()?;
                    s.r.as_mut_bytes().copy_from_slice(&r1);
                    s.s.as_mut_bytes().copy_from_slice(&s1);
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        // SIGC #2: authorized M4P2 key
        multb
            .add_in::<SignatureContainer, _>(|_, sb| {
                sb.add_in::<PublicKey, _>(|pkey, pb| {
                    pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                    let k = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
                    k.x.as_mut_bytes().copy_from_slice(&pk_x);
                    k.y.as_mut_bytes().copy_from_slice(&pk_y);
                    k.mldsa = mldsa_pk;
                    Ok(())
                })?;
                sb.add_in::<Signature, _>(|_, sigb| {
                    let s = sigb.add::<HybridP256MlDsa44Signature>()?;
                    s.r.as_mut_bytes().copy_from_slice(&r2);
                    s.s.as_mut_bytes().copy_from_slice(&s2);
                    s.mldsa = mldsa_sig;
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        let multi_bytes = multb.finish().into_bytes(&multi_buf).unwrap();
        let multi_source = SliceSource(multi_bytes);
        let (multi_imgd, multi_sigcs) = stream_and_validate_imgc(
            &multi_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        let m4p2_fp = HybridP256MlDsa44PublicMaterial {
            x: <[u32; 8]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 8]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: mldsa_pk,
        }
        .fingerprint_sha256();
        let mut m4p2_krot_buf = [0u32; 128];
        let (m4p2_krot, mut hkb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut m4p2_krot_buf).unwrap();
        m4p2_krot.version = 2;
        m4p2_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        m4p2_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        hkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP256MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p2_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let m4p2_krot_bytes = hkb.finish().into_bytes(&m4p2_krot_buf).unwrap();
        let m4p2_krot_item = TlvData::overlay_bytes(m4p2_krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        verify_krr_authorized_spans_streaming(
            &multi_source,
            &KrrVerifier(&m4p2_krot_item),
            &m4p2_krot_item,
            &multi_imgd,
            &s_spans[..multi_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // 4. VendorOrFamilyMismatch rejected even when KFIP matches:
        let mut bad_vf_buf = [0u32; 128];
        let (bad_vf, mut vfb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_vf_buf).unwrap();
        bad_vf.version = 2;
        bad_vf.image_vendor = ImageVendor {
            name: *b"OTHER\0\0\0",
        };
        bad_vf.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        vfb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP256MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p2_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_vf_bytes = vfb.finish().into_bytes(&bad_vf_buf).unwrap();
        let bad_vf_item = TlvData::overlay_bytes(bad_vf_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &multi_source,
                &KrrVerifier(&bad_vf_item),
                &bad_vf_item,
                &multi_imgd,
                &s_spans[..multi_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::VendorOrFamilyMismatch)
        );

        // Wrong image_family must also fail VendorOrFamilyMismatch:
        let mut bad_fam_buf = [0u32; 128];
        let (bad_fam, mut fmb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_fam_buf).unwrap();
        bad_fam.version = 2;
        bad_fam.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        bad_fam.image_family = ImageFamily {
            name: *b"OTHER\0\0\0",
        };
        fmb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP256MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p2_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_fam_bytes = fmb.finish().into_bytes(&bad_fam_buf).unwrap();
        let bad_fam_item = TlvData::overlay_bytes(bad_fam_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &multi_source,
                &KrrVerifier(&bad_fam_item),
                &bad_fam_item,
                &multi_imgd,
                &s_spans[..multi_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::VendorOrFamilyMismatch)
        );
    }
}
