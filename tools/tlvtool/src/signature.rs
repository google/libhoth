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

//! Offline signature attachment and byte-identical container integration for `krr sign`.

use crate::builder::MAX_MAILBOX_RECORD_SIZE_BYTES;
use crate::builder::UnsignedRecord;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::le_bytes;
use crate::crypto::le_words;
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::parse_mldsa44_signature;
use crate::crypto::parse_p256_public_key;
use crate::crypto::parse_p256_signature;
use crate::crypto::sha256;
use crate::crypto::to_hex;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use crypto_tlv::HybridP256MlDsa44PublicMaterial;
use openprot_fingerprints::FingerprintableKey;
use openprot_shake::Shake256;
use openprot_tlv::TlvBuilder;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use std::path::Path;

/// Length of the FIPS 204 message representative `mu`.
const MLDSA44_MU_LEN: usize = 64;

/// The four offline artefacts that make up one hybrid P-256 + ML-DSA-44 signature.
///
/// Generic over the representation so that the same field names describe the
/// inputs as paths on the way in and as bytes once loaded. Naming the fields
/// makes the otherwise interchangeable blobs impossible to transpose at a call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridMaterial<T> {
    pub ec_public_key: T,
    pub mldsa_public_key: T,
    pub ec_signature: T,
    pub mldsa_signature: T,
}

/// [`HybridMaterial`] as paths on disk.
pub type HybridSignatureFiles<'a> = HybridMaterial<&'a Path>;

impl HybridSignatureFiles<'_> {
    /// Loads the contents of all four files.
    pub fn read(&self) -> Result<HybridMaterial<Vec<u8>>> {
        let read = |label: &str, path: &Path| {
            std::fs::read(path)
                .with_context(|| format!("Failed to read {label} from {}", path.display()))
        };
        Ok(HybridMaterial {
            ec_public_key: read("EC public key", self.ec_public_key)?,
            mldsa_public_key: read("ML-DSA public key", self.mldsa_public_key)?,
            ec_signature: read("EC signature", self.ec_signature)?,
            mldsa_signature: read("ML-DSA signature", self.mldsa_signature)?,
        })
    }
}

/// Verifies an ECDSA P-256 signature over `SHA2-256(message)`.
///
/// Scalars are big-endian here; the little-endian form the RoT consumes is
/// produced only when the container is serialised.
fn verify_p256(
    x: &[u8; 32],
    y: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    message: &[u8],
) -> Result<()> {
    use ecdsa::signature::hazmat::PrehashVerifier;

    let point = p256::EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
    let key = p256::ecdsa::VerifyingKey::from_encoded_point(&point)
        .map_err(|_| anyhow!("public key is not a point on the P-256 curve"))?;
    let signature = ecdsa::Signature::from_scalars(*r, *s)
        .map_err(|_| anyhow!("(r, s) are not valid P-256 scalars"))?;
    key.verify_prehash(&sha256(message), &signature)
        .map_err(|_| anyhow!("signature does not match the record digest"))
}

/// Computes the FIPS 204 message representative `mu` exactly as the firmware does.
///
/// `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || message, 64)`, where the
/// two zero bytes are the pure-mode domain separator and an empty context.
fn mldsa44_mu(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], message: &[u8]) -> [u8; MLDSA44_MU_LEN] {
    let mut mu = [0u8; MLDSA44_MU_LEN];
    openprot_shake_sw::shake256(public_key, &mut mu);
    let mut shake = openprot_shake_sw::SoftShake256::new();
    shake.absorb(&mu);
    shake.absorb(&[0, 0]);
    shake.absorb(message);
    shake.squeeze(&mut mu);
    mu
}

/// Verifies an ML-DSA-44 signature over `message` in pure mode with an empty context.
fn verify_mldsa44(
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    signature: &[u8; MLDSA44_SIGNATURE_LEN],
    message: &[u8],
) -> Result<()> {
    unsafe extern "C" {
        /// Returns 1 when `signature` is valid for `mu` under `public_key`, 0 otherwise.
        fn mldsa44_tiny_verify_mu(
            public_key: *const u8,
            signature: *const u8,
            mu: *const u8,
        ) -> core::ffi::c_int;
    }

    let mu = mldsa44_mu(public_key, message);
    // SAFETY: the three pointers address live buffers of exactly
    // MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN and MLDSA44_MU_LEN bytes,
    // which is what `mldsa44_tiny_verify_mu` reads.
    let valid = unsafe {
        mldsa44_tiny_verify_mu(public_key.as_ptr(), signature.as_ptr(), mu.as_ptr()) == 1
    };
    ensure!(valid, "signature does not match the record");
    Ok(())
}

/// One parsed hybrid P-256 + ML-DSA-44 signature, in canonical big-endian form.
///
/// Parsing is kept separate from `SIGC` construction so that
/// [`SignedRecordBuilder::verify`] checks the very bytes that will be serialised.
#[derive(Debug, Clone)]
struct HybridSignature {
    key_domain: crypto_rust_proto::KeyDomain,
    x: [u8; 32],
    y: [u8; 32],
    mldsa_pk: [u8; MLDSA44_PUBLIC_KEY_LEN],
    r: [u8; 32],
    s: [u8; 32],
    mldsa_sig: [u8; MLDSA44_SIGNATURE_LEN],
}

impl HybridSignature {
    fn parse<T: AsRef<[u8]>>(
        key_domain: crypto_rust_proto::KeyDomain,
        material: &HybridMaterial<T>,
    ) -> Result<Self> {
        let (x, y) = parse_p256_public_key(material.ec_public_key.as_ref())
            .context("Failed to parse EC public key")?;
        let mldsa_pk = parse_mldsa44_public_key(material.mldsa_public_key.as_ref())
            .context("Failed to parse ML-DSA public key")?;
        let (r, s) = parse_p256_signature(material.ec_signature.as_ref())
            .context("Failed to parse EC signature")?;
        let mldsa_sig = parse_mldsa44_signature(material.mldsa_signature.as_ref())
            .context("Failed to parse ML-DSA signature")?;
        Ok(Self {
            key_domain,
            x,
            y,
            mldsa_pk,
            r,
            s,
            mldsa_sig,
        })
    }

    /// Hex OTP fingerprint of the signing authority this signature names.
    ///
    /// The OTP value pins exactly the key material the device will see, so it is
    /// computed by the firmware's fingerprint over the little-endian words.
    fn otp_fingerprint(&self) -> String {
        let authority = HybridP256MlDsa44PublicMaterial {
            x: le_words(&self.x),
            y: le_words(&self.y),
            mldsa: self.mldsa_pk,
        };
        to_hex(&authority.fingerprint_sha256())
    }

    /// Checks both halves against `message`, classical first, as the RoT does.
    fn verify(&self, index: usize, message: &[u8]) -> Result<()> {
        let failed = |algorithm| {
            format!("Signature {index} failed {algorithm} verification over the unsigned record")
        };
        verify_p256(&self.x, &self.y, &self.r, &self.s, message)
            .with_context(|| failed("ECDSA-P256"))?;
        verify_mldsa44(&self.mldsa_pk, &self.mldsa_sig, message)
            .with_context(|| failed("ML-DSA-44"))
    }

    fn to_proto(&self) -> crypto_rust_proto::SignatureContainer {
        protobuf::proto!(crypto_rust_proto::SignatureContainer {
            public_key: crypto_rust_proto::PublicKey {
                key_domain: self.key_domain,
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                    x: le_bytes(&self.x).to_vec(),
                    y: le_bytes(&self.y).to_vec(),
                    mldsa: self.mldsa_pk.to_vec(),
                }
            },
            signature: crypto_rust_proto::Signature {
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                    r: le_bytes(&self.r).to_vec(),
                    s: le_bytes(&self.s).to_vec(),
                    mldsa: self.mldsa_sig.to_vec(),
                }
            }
        })
    }
}

/// Views `data` as the single `T` container it is expected to hold.
fn root_container<T: TlvObject>(data: &TlvData) -> Result<TlvItem<'_, T>> {
    data.iter::<T>().next().with_context(|| {
        format!(
            "TLV image is missing its '{}' root container",
            String::from_utf8_lossy(&T::TAG.to_le_bytes())
        )
    })
}

/// Fluent builder for integrating offline signatures into `SignedDescriptor` (`KRSD`).
///
/// Signatures are held as parsed key material rather than encoded containers, so
/// [`Self::verify`] can check them before anything is serialised. `verify` is the
/// only route to a [`VerifiedSignedRecordBuilder`], and therefore to a wire image:
/// `tlvtool` cannot emit a `KRSD` carrying a signature it has not checked.
#[derive(Debug, Clone)]
pub struct SignedRecordBuilder {
    unsigned: UnsignedRecord,
    signatures: Vec<HybridSignature>,
    expected_otp_fingerprint: Option<String>,
}

impl SignedRecordBuilder {
    pub fn new(unsigned: UnsignedRecord) -> Self {
        Self {
            unsigned,
            signatures: Vec::new(),
            expected_otp_fingerprint: None,
        }
    }

    pub fn from_unsigned_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self::new(UnsignedRecord::from_bytes(bytes)?))
    }

    pub fn from_unsigned_file(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(UnsignedRecord::from_file(path)?))
    }

    pub fn expect_otp_fingerprint(mut self, fingerprint: [u8; 32]) -> Self {
        self.expected_otp_fingerprint = Some(to_hex(&fingerprint));
        self
    }

    pub fn add_hybrid_signature<T: AsRef<[u8]>>(
        mut self,
        key_domain: crypto_rust_proto::KeyDomain,
        material: &HybridMaterial<T>,
    ) -> Result<Self> {
        let signature = HybridSignature::parse(key_domain, material)?;
        self.signatures.push(signature);
        Ok(self)
    }

    pub fn add_hybrid_signature_files(
        self,
        key_domain: crypto_rust_proto::KeyDomain,
        files: HybridSignatureFiles<'_>,
    ) -> Result<Self> {
        let material = files.read()?;
        self.add_hybrid_signature(key_domain, &material)
    }

    /// Checks every signature against the unsigned `KROT` record and any
    /// expected signing-authority OTP fingerprint.
    ///
    /// The message is the `KROT` container in full, header included, which is
    /// exactly the slice the RoT hashes and exactly what [`Self::build`] embeds.
    pub fn verify(self) -> Result<VerifiedSignedRecordBuilder> {
        ensure!(
            !self.signatures.is_empty(),
            "At least one signature container must be provided"
        );
        let message = self.unsigned.as_bytes();
        for (index, signature) in self.signatures.iter().enumerate() {
            if let Some(expected) = &self.expected_otp_fingerprint {
                let actual = signature.otp_fingerprint();
                ensure!(
                    *expected == actual,
                    "Signing authority OTP fingerprint mismatch: expected {expected}, the signing key is {actual}"
                );
            }
            signature.verify(index, message)?;
        }
        Ok(VerifiedSignedRecordBuilder(self))
    }
}

/// A [`SignedRecordBuilder`] whose signatures have all been verified.
///
/// There is no public constructor: the only way to obtain one is
/// [`SignedRecordBuilder::verify`].
#[derive(Debug, Clone)]
pub struct VerifiedSignedRecordBuilder(SignedRecordBuilder);

impl VerifiedSignedRecordBuilder {
    /// Hex OTP fingerprint of the signing authority, for the operator to
    /// provision into the target RoT.
    ///
    /// This names the key, not the record: it is derived from the public
    /// material and never appears in the emitted `KRSD` bytes.
    pub fn otp_fingerprint(&self) -> String {
        // Verification guarantees at least one signature.
        self.0.signatures[0].otp_fingerprint()
    }

    /// Wraps the frozen `KROT` record and every encoded `SIGC` in a `KRSD` container.
    ///
    /// Children are copied verbatim by [`TlvBuilder::add_copy`], so unknown sub-TLVs
    /// in the unsigned record survive signing byte-for-byte.
    pub fn build(self) -> Result<SignedRecord> {
        let Self(this) = self;

        // Encode every `SIGC` up front: the TLV builder copies out of these
        // buffers, so they have to outlive it.
        let sigc_words = this
            .signatures
            .iter()
            .map(|signature| {
                openprot_tlv_proto_conv::message_to_tlv(
                    key_rotation_descriptor::descriptor_set(),
                    &signature.to_proto(),
                )
                .context("Failed to convert signature container to TLV wire format")
            })
            .collect::<Result<Vec<_>>>()?;

        let unsigned_bytes = this.unsigned.as_bytes();
        let unsigned_size = unsigned_bytes.len();
        let unsigned_data = TlvData::overlay_bytes(unsigned_bytes)
            .map_err(|_| anyhow!("Unsigned record has invalid alignment or length"))?;
        let krot_item = root_container::<proto::key_rotation::Descriptor>(unsigned_data)?;

        // `add_copy` only reports *that* the destination ran out of room, so work
        // out the size the operator needs to see before handing the buffer over.
        let sigc_size: usize = sigc_words.iter().map(|w| w.len() * size_of::<u32>()).sum();
        let total_size = size_of::<TlvHeader>() + unsigned_size + sigc_size;
        let too_large = || {
            anyhow!(
                "Signed record size ({total_size} bytes) exceeds mailbox capacity \
                 ({MAX_MAILBOX_RECORD_SIZE_BYTES} bytes)"
            )
        };

        let mut buf = vec![0u32; MAX_MAILBOX_RECORD_SIZE_BYTES / 4];
        let (_, mut krsd) = TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut buf)
            .map_err(|_| too_large())?;

        krsd.add_copy(&krot_item).map_err(|_| too_large())?;

        for words in &sigc_words {
            let sigc =
                root_container::<proto::crypto::SignatureContainer>(TlvData::overlay(words))?;
            krsd.add_copy(&sigc).map_err(|_| too_large())?;
        }

        let tlv_bytes = krsd
            .finish()
            .into_bytes(&buf)
            .map_err(|_| too_large())?
            .to_vec();

        // Signing is only meaningful if what we shipped is what was signed.
        let embedded =
            tlv_bytes.get(size_of::<TlvHeader>()..size_of::<TlvHeader>() + unsigned_size);
        ensure!(
            embedded == Some(this.unsigned.as_bytes()),
            "Embedded unsigned record is not byte-identical to the signed input; \
             the attached signatures would not verify"
        );

        Ok(SignedRecord {
            tlv_bytes,
            unsigned_size,
        })
    }
}

/// A validated signed key rotation record wire image (`KRSD`).
#[derive(Debug, Clone)]
pub struct SignedRecord {
    tlv_bytes: Vec<u8>,
    unsigned_size: usize,
}

impl SignedRecord {
    pub fn as_bytes(&self) -> &[u8] {
        &self.tlv_bytes
    }

    pub fn to_bytes(self) -> Vec<u8> {
        self.tlv_bytes
    }

    /// Size of the embedded unsigned `KROT` record, in bytes.
    pub fn unsigned_size(&self) -> usize {
        self.unsigned_size
    }

    /// Size of the complete `KRSD` wire image, in bytes.
    pub fn signed_size(&self) -> usize {
        self.tlv_bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::RecordBuilder;
    use crate::crypto::Algorithm;
    use zerocopy::IntoBytes;

    /// A fixed P-256 private scalar. Any value in `[1, n)` works.
    const EC_PRIVATE_SCALAR: [u8; 32] = [0x2a; 32];

    /// A fixed ML-DSA-44 private seed.
    const MLDSA_SEED: [u8; 32] = [0x5c; 32];

    /// Mints a genuinely verifying hybrid signature over `message`.
    ///
    /// The ML-DSA half is signed through embedpqc's one-shot pure API, while
    /// [`verify_mldsa44`] checks it through the `mu` this crate derives itself.
    /// Two independent derivations of `mu` therefore have to agree for any of
    /// these tests to pass.
    fn sign(message: &[u8]) -> HybridMaterial<Vec<u8>> {
        let signed = tlvtool_test_signer::sign(&EC_PRIVATE_SCALAR, &MLDSA_SEED, message);
        HybridMaterial {
            ec_public_key: signed.ec_public_key,
            mldsa_public_key: signed.mldsa_public_key,
            ec_signature: signed.ec_signature,
            mldsa_signature: signed.mldsa_signature,
        }
    }

    /// `SHA2-256(x_le || y_le || mldsa_pk)`, the OTP value naming the authority.
    ///
    /// Computed here from the raw key bytes rather than through
    /// `FingerprintableKey`, so the tests do not check the builder against the
    /// very function it uses.
    fn authority_fingerprint(material: &HybridMaterial<Vec<u8>>) -> [u8; 32] {
        let (x, y) = parse_p256_public_key(&material.ec_public_key).unwrap();
        let mut preimage = le_bytes(&x).to_vec();
        preimage.extend_from_slice(&le_bytes(&y));
        preimage.extend_from_slice(&material.mldsa_public_key);
        sha256(&preimage)
    }

    /// A minimal unsigned `KROT` record to sign in these tests.
    fn unsigned_record() -> UnsignedRecord {
        RecordBuilder::new()
            .version(3)
            .image_vendor("VNDR")
            .image_family("FAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::Mldsa,
                [0x11u8; 32],
            )
            .build_unsigned()
            .unwrap()
    }

    /// Whether `needle` occurs contiguously inside `haystack`.
    fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn test_sigc_carries_little_endian_scalars() {
        let x: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let y: [u8; 32] = core::array::from_fn(|i| 0x50 + i as u8);
        let r: [u8; 32] = core::array::from_fn(|i| 0x90 + i as u8);
        let s: [u8; 32] = core::array::from_fn(|i| 0xc0 + i as u8);
        let mut ec_key = x.to_vec();
        ec_key.extend_from_slice(&y);
        let mut ec_sig = r.to_vec();
        ec_sig.extend_from_slice(&s);
        let material = HybridMaterial {
            ec_public_key: ec_key.as_slice(),
            mldsa_public_key: &[3u8; MLDSA44_PUBLIC_KEY_LEN],
            ec_signature: ec_sig.as_slice(),
            mldsa_signature: &[2u8; MLDSA44_SIGNATURE_LEN],
        };

        // Byte order is a property of serialisation, so this deliberately does
        // not verify: arbitrary scalars make the swap obvious in the assertions.
        let sigc = HybridSignature::parse(crypto_rust_proto::KeyDomain::Rotr, &material)
            .unwrap()
            .to_proto();
        let wire = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &sigc,
        )
        .unwrap();
        let wire = wire.as_bytes();

        // Every 256-bit integer is on the wire least-significant byte first,
        // and never in the big-endian order it was parsed from.
        for be in [x, y, r, s] {
            assert!(
                contains_slice(wire, &le_bytes(&be)),
                "{be:02x?} not LE on the wire"
            );
            assert!(
                !contains_slice(wire, &be),
                "{be:02x?} leaked as BE onto the wire"
            );
        }
    }

    /// Asserts that `bytes` inspect as a `KRSD` wrapping a `KROT` and a `SIGC`.
    fn assert_signed_shape(bytes: &[u8]) {
        let report = crate::inspect::inspect_file(bytes).unwrap();
        for tag in ["KRSD", "KROT", "SIGC"] {
            assert!(
                report.contains(&format!("Tag: '{}'", tag)),
                "expected a '{}' container in:\n{}",
                tag,
                report
            );
        }
    }

    #[test]
    fn test_hybrid_signature_integration() {
        let unsigned = unsigned_record();
        let material = sign(unsigned.as_bytes());

        let verified = SignedRecordBuilder::new(unsigned)
            .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
            .unwrap()
            .verify()
            .expect("Freshly minted signatures must verify");

        assert_eq!(
            verified.otp_fingerprint(),
            to_hex(&authority_fingerprint(&material))
        );

        let signed = verified
            .build()
            .expect("Hybrid signature integration failed");
        assert_eq!(signed.signed_size(), signed.as_bytes().len());
        assert!(
            signed.signed_size() > 3800 && signed.signed_size() <= MAX_MAILBOX_RECORD_SIZE_BYTES
        );
        assert_signed_shape(signed.as_bytes());
    }

    /// Each single-byte corruption the verifier is expected to catch, and where.
    #[test]
    fn test_tampered_material_is_rejected() {
        /// What was corrupted, which algorithm should notice, and how to corrupt it.
        type TamperCase = (&'static str, &'static str, fn(&mut HybridMaterial<Vec<u8>>));

        let unsigned = unsigned_record();
        let pristine = sign(unsigned.as_bytes());

        let cases: [TamperCase; 4] = [
            ("EC signature", "ECDSA-P256", |m| m.ec_signature[0] ^= 0x01),
            ("EC public key", "ECDSA-P256", |m| {
                m.ec_public_key[1] ^= 0x01
            }),
            ("ML-DSA signature", "ML-DSA-44", |m| {
                m.mldsa_signature[0] ^= 0x01
            }),
            ("ML-DSA public key", "ML-DSA-44", |m| {
                m.mldsa_public_key[0] ^= 0x01
            }),
        ];

        for (what, algorithm, tamper) in cases {
            let mut material = pristine.clone();
            tamper(&mut material);
            let err = SignedRecordBuilder::new(unsigned.clone())
                .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
                .unwrap()
                .verify()
                .expect_err(&format!("a corrupted {} must not verify", what))
                .to_string();
            assert_eq!(
                err,
                format!("Signature 0 failed {algorithm} verification over the unsigned record"),
                "{what}"
            );
        }

        // Corrupting the record itself invalidates signatures over the original.
        let mut bytes = unsigned.to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let err = SignedRecordBuilder::new(UnsignedRecord::from_bytes(&bytes).unwrap())
            .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &pristine)
            .unwrap()
            .verify()
            .expect_err("signatures must not verify over a modified record")
            .to_string();
        assert!(
            err.contains("verification over the unsigned record"),
            "{err}"
        );
    }

    #[test]
    fn test_expected_otp_fingerprint_gates_the_signing_key() {
        let unsigned = unsigned_record();
        let material = sign(unsigned.as_bytes());
        let expected = authority_fingerprint(&material);

        // The authority the operator named is the one holding the key.
        assert!(
            SignedRecordBuilder::new(unsigned.clone())
                .expect_otp_fingerprint(expected)
                .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
                .unwrap()
                .verify()
                .is_ok()
        );

        // Any other key would produce a record the target RoT rejects.
        let err = SignedRecordBuilder::new(unsigned.clone())
            .expect_otp_fingerprint([0x42u8; 32])
            .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
            .unwrap()
            .verify()
            .expect_err("signing with an unexpected authority must fail")
            .to_string();
        assert!(err.contains("OTP fingerprint mismatch"), "{err}");
        assert!(err.contains(&to_hex(&[0x42u8; 32])), "{err}");
        assert!(err.contains(&to_hex(&expected)), "{err}");

        // Setting the expected fingerprint after attaching the signature still enforces it.
        let err = SignedRecordBuilder::new(unsigned)
            .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
            .unwrap()
            .expect_otp_fingerprint([0x42u8; 32])
            .verify()
            .expect_err("reversed builder order must still check fingerprint")
            .to_string();
        assert!(err.contains("OTP fingerprint mismatch"), "{err}");
    }

    #[test]
    fn test_empty_signatures_rejected() {
        assert!(
            SignedRecordBuilder::new(unsigned_record())
                .verify()
                .is_err()
        );
    }

    #[test]
    fn test_oversized_signed_record_rejected() {
        let unsigned = unsigned_record();
        let material = sign(unsigned.as_bytes());
        let domain = crypto_rust_proto::KeyDomain::Rotr;

        // Two hybrid signatures (~7.9 KiB) verify individually, but exceed
        // MAX_MAILBOX_RECORD_SIZE_BYTES (6128 bytes) when serialised into KRSD.
        let err = SignedRecordBuilder::new(unsigned)
            .add_hybrid_signature(domain, &material)
            .unwrap()
            .add_hybrid_signature(domain, &material)
            .unwrap()
            .verify()
            .expect("both signatures must verify")
            .build()
            .expect_err("two hybrid signatures must exceed mailbox capacity")
            .to_string();
        assert!(err.contains("exceeds mailbox capacity"), "{err}");
    }

    #[test]
    fn test_sign_preserves_unknown_sub_tlvs_byte_for_byte() {
        let unsigned = RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("FAMLY")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::P256,
                [0xAAu8; 32],
            )
            .build_unsigned()
            .unwrap();

        // Inject a custom/unknown proprietary sub-TLV ("CUST", 1 word payload = 0xDEADBEEF)
        // directly into the frozen `KROT` binary image.
        let mut modified_krot_bytes = unsigned.to_bytes();
        let custom_sub_tlv: [u32; 3] = [
            u32::from_le_bytes(*b"CUST"),
            1, // word_len = 1 word
            0xDEAD_BEEF,
        ];
        modified_krot_bytes.extend_from_slice(custom_sub_tlv.as_bytes());
        // Update KROT header word_len (at byte offset 4..6) to include the 3 extra words.
        let old_word_len = u16::from_le_bytes([modified_krot_bytes[4], modified_krot_bytes[5]]);
        let new_word_len = old_word_len + 3;
        modified_krot_bytes[4..6].copy_from_slice(&new_word_len.to_le_bytes());

        let frozen_unsigned = UnsignedRecord::from_bytes(&modified_krot_bytes)
            .expect("Frozen unsigned record with custom sub-TLV should be valid");

        // Signing the modified bytes also proves the signed message covers the
        // whole `KROT` container, unknown sub-TLVs included.
        let material = sign(frozen_unsigned.as_bytes());
        let signed = SignedRecordBuilder::new(frozen_unsigned)
            .add_hybrid_signature(crypto_rust_proto::KeyDomain::Rotr, &material)
            .unwrap()
            .verify()
            .expect("Signatures over the frozen record must verify")
            .build()
            .expect("Signing frozen record failed");

        // Verify the KRSD header is followed by the EXACT byte-for-byte modified_krot_bytes!
        let signed_bytes = signed.as_bytes();
        let header_len = size_of::<TlvHeader>();
        assert_eq!(
            &signed_bytes[header_len..header_len + modified_krot_bytes.len()],
            &modified_krot_bytes[..],
            "Embedded KROT bytes in KRSD must be 100% byte-identical to input unsigned record!"
        );

        // Verify that `tlvtool inspect` surfaces the outer containers.
        assert_signed_shape(signed_bytes);
    }
}
