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

//! Cryptographic primitives, public key parsing, and key fingerprints.
//!
//! Every parser accepts the encodings that real signing services hand out
//! (raw, DER/SPKI, PEM) and normalises them into the `crypto_tlv` public
//! material structs the firmware uses. Fingerprints are then computed by the
//! firmware's own [`FingerprintableKey`] implementation, so the tool cannot
//! disagree with the device about what a fingerprint covers.
//!
//! # Byte order
//!
//! `crypto.proto` stores EC coordinates and scalars **little-endian** on
//! the wire, so their parsers return big-endian DER bytes and convert once in
//! [`le_bytes`] / [`le_words`]. RSA moduli stay **big-endian** to match the
//! V1 payload `ImageDescriptor` bytes that firmware fingerprints on flash.

use alloc::string::String;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use base64::Engine as _;
use crypto_tlv::HybridP256MlDsa44PublicMaterial;
use crypto_tlv::HybridP256SlhDsaPublicMaterial;
use crypto_tlv::HybridP384MlDsa44PublicMaterial;
use crypto_tlv::HybridP384SlhDsaPublicMaterial;
use crypto_tlv::MlDsa44PublicMaterial;
use crypto_tlv::P256PublicMaterial;
use crypto_tlv::P384PublicMaterial;
use crypto_tlv::Rsa2048PublicMaterial;
use crypto_tlv::Rsa3072PublicMaterial;
use crypto_tlv::Rsa4096PublicMaterial;
use crypto_tlv::SlhDsaPublicMaterial;
use openprot_fingerprints::FingerprintableKey;
use serde::Deserialize;
use serde::Serialize;

// -----------------------------------------------------------------------------
// FIPS 180-4 SHA2-256 (via openprot_sha256_sw)
// -----------------------------------------------------------------------------

pub use openprot_sha256_sw::Sha256;
pub use openprot_sha256_sw::sha256;

/// Length of an ML-DSA-44 public key, in bytes.
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;

/// Length of an ML-DSA-44 signature, in bytes.
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;

/// Length of a raw P-256 public key (`x || y`), in bytes.
pub const P256_PUBLIC_KEY_LEN: usize = 64;

/// Length of a raw P-256 signature (`r || s`), in bytes.
pub const P256_SIGNATURE_LEN: usize = 64;

/// Length of a raw P-384 public key (`x || y`), in bytes.
pub const P384_PUBLIC_KEY_LEN: usize = 96;

/// Length of a raw P-384 signature (`r || s`), in bytes.
pub const P384_SIGNATURE_LEN: usize = 96;

/// Length of an SLH-DSA-SHA2-128s public key (`PK.seed || PK.root`), in bytes.
pub const SLHDSA128S_PUBLIC_KEY_LEN: usize = 32;

/// The only RSA public exponent the firmware supports (F4); it is not carried
/// on the wire, so any other exponent must be rejected at build time.
const RSA_PUBLIC_EXPONENT_F4: [u8; 3] = [0x01, 0x00, 0x01];

/// DER `AlgorithmIdentifier` contents for ECDSA P-256 (`id-ecPublicKey`, `prime256v1`).
const P256_SPKI_ALGORITHM_ID: [u8; 19] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // 1.2.840.10045.2.1
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // 1.2.840.10045.3.1.7
];

/// DER `AlgorithmIdentifier` contents for ECDSA P-384 (`id-ecPublicKey`, `secp384r1`).
const P384_SPKI_ALGORITHM_ID: [u8; 16] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // 1.2.840.10045.2.1
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // 1.3.132.0.34
];

// -----------------------------------------------------------------------------
// Encoding Utilities
// -----------------------------------------------------------------------------

pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    Ok(hex::decode(clean)?)
}

/// Decodes `s` as either hex or standard base64.
pub fn decode_hex_or_base64(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim();
    from_hex(clean)
        .ok()
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(clean).ok())
}

/// Strips PEM armour from `data` and decodes the body as hex or base64.
///
/// Returns `None` if `data` is not UTF-8 text or the body does not decode.
fn decode_pem(data: &[u8]) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(data).ok()?;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    decode_hex_or_base64(&body)
}

/// Tries `parse` on `data` as given, then on its PEM-decoded body.
fn raw_or_pem<T>(data: &[u8], parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    parse(data).or_else(|| decode_pem(data).as_deref().and_then(parse))
}

/// Reverses a big-endian `N`-byte integer into the little-endian byte order
/// `crypto.proto` mandates for EC coordinates and scalars.
pub fn le_bytes<const N: usize>(be: &[u8; N]) -> [u8; N] {
    let mut le = *be;
    le.reverse();
    le
}

/// Packs a big-endian `N`-byte integer into little-endian `[u32; W]`
/// (`word[0]` holds the least significant 32 bits).
pub fn le_words<const N: usize, const W: usize>(be: &[u8; N]) -> [u32; W] {
    words_of(&le_bytes(be))
}

/// Views `N` bytes as the `W` native TLV words they occupy, in memory order.
fn words_of<const N: usize, const W: usize>(bytes: &[u8; N]) -> [u32; W] {
    const { assert!(N == 4 * W, "N must be exactly 4 * W bytes") };
    core::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

// -----------------------------------------------------------------------------
// Minimal DER reader
// -----------------------------------------------------------------------------

const DER_INTEGER: u8 = 0x02;
const DER_BIT_STRING: u8 = 0x03;
const DER_SEQUENCE: u8 = 0x30;

/// Reads the next DER `(tag, value)` from `data`, advancing `pos` past it.
///
/// Handles short- and long-form lengths. Every access is bounds checked, so a
/// truncated or malformed encoding yields `None` rather than panicking on
/// untrusted input.
fn der_next<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    let first = *data.get(*pos + 1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len_bytes = data.get(*pos + 2..*pos + 2 + n)?;
        (
            len_bytes
                .iter()
                .fold(0usize, |acc, b| acc << 8 | *b as usize),
            2 + n,
        )
    };
    let value = data.get(*pos + hdr..*pos + hdr + len)?;
    *pos += hdr + len;
    Some((tag, value))
}

/// Reads the next DER element, requiring it to carry `tag`.
fn der_expect<'a>(data: &'a [u8], pos: &mut usize, tag: u8) -> Option<&'a [u8]> {
    match der_next(data, pos)? {
        (t, value) if t == tag => Some(value),
        _ => None,
    }
}

/// Strips the sign-padding octet DER adds to non-negative INTEGERs whose top
/// bit is set.
fn der_unsigned(value: &[u8]) -> &[u8] {
    match value {
        [0x00, rest @ ..] if !rest.is_empty() => rest,
        _ => value,
    }
}

// -----------------------------------------------------------------------------
// ECDSA (P-256 / P-384) Public Key & Signature Parsing
// -----------------------------------------------------------------------------

/// Splits a `2 * N`-byte `a || b` buffer into its two `N`-byte halves.
fn split_halves<const N: usize, const M: usize>(data: &[u8; M]) -> ([u8; N], [u8; N]) {
    const { assert!(M == 2 * N, "M must be exactly 2 * N bytes") };
    let (a, b) = data.split_at(N);
    (a.try_into().unwrap(), b.try_into().unwrap())
}

/// Extracts an uncompressed SEC1 point (`0x04 || X || Y`) with `N`-byte
/// coordinates from a bare point or a DER X.509 `SubjectPublicKeyInfo` whose
/// `AlgorithmIdentifier` contents equal `algorithm_id`.
fn uncompressed_point<const N: usize>(
    data: &[u8],
    algorithm_id: &[u8],
) -> Option<([u8; N], [u8; N])> {
    let raw = if data.len() == 2 * N + 1 {
        data
    } else {
        let (alg_id, key) = spki_parts(data)?;
        if alg_id != algorithm_id {
            return None;
        }
        key
    };
    let [0x04, rest @ ..] = raw else {
        return None;
    };
    if rest.len() != 2 * N {
        return None;
    }
    let (x, y) = rest.split_at(N);
    Some((x.try_into().ok()?, y.try_into().ok()?))
}

/// Parses a P-256 public key into its big-endian `(x, y)` coordinates.
pub fn parse_p256_public_key(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P256_PUBLIC_KEY_LEN]>::try_from(data) {
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    raw_or_pem(data, |d| uncompressed_point(d, &P256_SPKI_ALGORITHM_ID))
        .context("Unrecognized P-256 public key encoding")
}

/// Parses a P-256 signature into its big-endian `(r, s)` scalars.
pub fn parse_p256_signature(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if let Ok(rs) = <&[u8; P256_SIGNATURE_LEN]>::try_from(data) {
        return Ok(split_halves(rs));
    }
    parse_der_signature(data).context("Expected 64-byte raw or DER P-256 signature")
}

/// Parses a P-384 public key into its big-endian `(x, y)` coordinates.
pub fn parse_p384_public_key(data: &[u8]) -> Result<([u8; 48], [u8; 48])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P384_PUBLIC_KEY_LEN]>::try_from(data) {
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    raw_or_pem(data, |d| uncompressed_point(d, &P384_SPKI_ALGORITHM_ID))
        .context("Unrecognized P-384 public key encoding")
}

/// Parses a P-384 signature into its big-endian `(r, s)` scalars.
pub fn parse_p384_signature(data: &[u8]) -> Result<([u8; 48], [u8; 48])> {
    if let Ok(rs) = <&[u8; P384_SIGNATURE_LEN]>::try_from(data) {
        return Ok(split_halves(rs));
    }
    parse_der_signature(data).context("Expected 96-byte raw or DER P-384 signature")
}

/// Parses a DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature with
/// `N`-byte scalars.
fn parse_der_signature<const N: usize>(data: &[u8]) -> Option<([u8; N], [u8; N])> {
    let seq = der_expect(data, &mut 0, DER_SEQUENCE)?;
    let mut pos = 0;
    let r = left_pad(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?))?;
    let s = left_pad(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?))?;
    Some((r, s))
}

/// Left-pads a big-endian integer of at most `N` bytes to exactly `N`.
fn left_pad<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() > N {
        return None;
    }
    let mut out = [0u8; N];
    out[N - bytes.len()..].copy_from_slice(bytes);
    Some(out)
}

// -----------------------------------------------------------------------------
// ML-DSA-44 / SLH-DSA Public Key & Signature Parsing
// -----------------------------------------------------------------------------

/// Splits an X.509 `SubjectPublicKeyInfo`
/// (`SEQUENCE { AlgorithmIdentifier, BIT STRING { 0x00, key } }`) into its
/// raw `AlgorithmIdentifier` contents and `subjectPublicKey` payload bytes.
fn spki_parts(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer_pos = 0;
    let spki = der_expect(data, &mut outer_pos, DER_SEQUENCE)?;
    if outer_pos != data.len() {
        return None;
    }
    let mut pos = 0;
    let alg_id = der_expect(spki, &mut pos, DER_SEQUENCE)?;
    let [0x00, key @ ..] = der_expect(spki, &mut pos, DER_BIT_STRING)? else {
        return None;
    };
    (pos == spki.len()).then_some((alg_id, key))
}

/// The `subjectPublicKey` payload of an X.509 `SubjectPublicKeyInfo`.
fn spki_key(data: &[u8]) -> Option<&[u8]> {
    spki_parts(data).map(|(_, key)| key)
}

/// An `N`-byte opaque public key, either bare or wrapped in DER SPKI.
fn raw_or_spki<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    data.try_into()
        .ok()
        .or_else(|| spki_key(data)?.try_into().ok())
}

pub fn parse_mldsa44_public_key(data: &[u8]) -> Result<[u8; MLDSA44_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, raw_or_spki).context("Expected 1312-byte raw or SPKI PEM ML-DSA-44 public key")
}

/// Parses an SLH-DSA-SHA2-128s public key from raw bytes, `RAW:SPHINCS+` PEM,
/// or DER/PEM SPKI.
pub fn parse_slhdsa128s_public_key(data: &[u8]) -> Result<[u8; SLHDSA128S_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, raw_or_spki)
        .context("Expected 32-byte raw, RAW PEM, or SPKI SLH-DSA-SHA2-128s public key")
}

pub fn parse_mldsa44_signature(data: &[u8]) -> Result<[u8; MLDSA44_SIGNATURE_LEN]> {
    raw_or_pem(data, |b| <[u8; MLDSA44_SIGNATURE_LEN]>::try_from(b).ok())
        .context("Expected 2420-byte raw, hex, or base64 ML-DSA-44 signature")
}

// -----------------------------------------------------------------------------
// RSA Public Key Parsing
// -----------------------------------------------------------------------------

/// Parses a PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`
/// into big-endian `(n, e)` with DER sign padding removed.
fn rsa_pkcs1(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let seq = der_expect(data, &mut 0, DER_SEQUENCE)?;
    let mut pos = 0;
    let n = der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?);
    let e = der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?);
    Some((n, e))
}

/// Parses either a PKCS#1 `RSAPublicKey` or an X.509 `SubjectPublicKeyInfo`
/// wrapping one, returning big-endian `(n, e)`.
fn rsa_der(data: &[u8]) -> Option<(&[u8], &[u8])> {
    rsa_pkcs1(data).or_else(|| rsa_pkcs1(spki_key(data)?))
}

/// Parses an RSA public key (DER/PEM, PKCS#1 or SPKI) whose modulus is exactly
/// `N` bytes and whose exponent is 65537, returning the big-endian modulus.
pub fn parse_rsa_public_key<const N: usize>(data: &[u8]) -> Result<[u8; N]> {
    let (n, e) = raw_or_pem(data, |b| rsa_der(b).map(|(n, e)| (n.to_vec(), e.to_vec())))
        .context("Unrecognized RSA public key encoding")?;
    ensure!(
        e == RSA_PUBLIC_EXPONENT_F4,
        "RSA public exponent must be 65537 (got 0x{})",
        to_hex(&e)
    );
    <[u8; N]>::try_from(n.as_slice())
        .map_err(|_| anyhow!("RSA modulus must be {} bits (got {})", N * 8, n.len() * 8))
}

// -----------------------------------------------------------------------------
// Key Material & Fingerprints
// -----------------------------------------------------------------------------

/// Signature algorithm selecting which `KeyFingerprint` arm a key populates.
///
/// Variant names and their `snake_case` JSON spellings track the `key_type`
/// oneof in `crypto.proto` one-to-one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    P256,
    Slhdsa,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    HybridP256Slhdsa,
    Mldsa,
    HybridP256Mldsa,
    P384,
    HybridP384Slhdsa,
    HybridP384Mldsa,
}

impl Algorithm {
    /// Whether keys of this algorithm are supplied as an EC part and a PQ part.
    pub fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::HybridP256Slhdsa
                | Self::HybridP256Mldsa
                | Self::HybridP384Slhdsa
                | Self::HybridP384Mldsa
        )
    }
}

/// Encoded public key input, shaped by whether the algorithm is hybrid.
#[derive(Debug, Clone, Copy)]
pub enum KeyBytes<'a> {
    Single(&'a [u8]),
    Hybrid { ec: &'a [u8], pq: &'a [u8] },
}

/// A public key in the exact form the firmware fingerprints it.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyMaterial {
    P256(P256PublicMaterial),
    Slhdsa(SlhDsaPublicMaterial),
    Rsa2048(Rsa2048PublicMaterial),
    Rsa3072(Rsa3072PublicMaterial),
    Rsa4096(Rsa4096PublicMaterial),
    HybridP256Slhdsa(HybridP256SlhDsaPublicMaterial),
    Mldsa(MlDsa44PublicMaterial),
    HybridP256Mldsa(HybridP256MlDsa44PublicMaterial),
    P384(P384PublicMaterial),
    HybridP384Slhdsa(HybridP384SlhDsaPublicMaterial),
    HybridP384Mldsa(HybridP384MlDsa44PublicMaterial),
}

/// Builds the little-endian P-256 coordinates of `key`.
fn p256_words(key: &[u8]) -> Result<([u32; 8], [u32; 8])> {
    let (x, y) = parse_p256_public_key(key)?;
    Ok((le_words(&x), le_words(&y)))
}

/// Builds the little-endian P-384 coordinates of `key`.
fn p384_words(key: &[u8]) -> Result<([u32; 12], [u32; 12])> {
    let (x, y) = parse_p384_public_key(key)?;
    Ok((le_words(&x), le_words(&y)))
}

fn slhdsa_words(key: &[u8]) -> Result<[u32; 8]> {
    // Opaque hash bytes, not an integer: kept in memory order.
    Ok(words_of(&parse_slhdsa128s_public_key(key)?))
}

impl KeyMaterial {
    /// Parses `bytes` as an `algorithm` public key.
    pub fn parse(algorithm: Algorithm, bytes: KeyBytes<'_>) -> Result<Self> {
        let (key, pq) = match (algorithm.is_hybrid(), bytes) {
            (false, KeyBytes::Single(key)) => (key, None),
            (true, KeyBytes::Hybrid { ec, pq }) => (ec, Some(pq)),
            (true, KeyBytes::Single(_)) => {
                bail!("{algorithm:?} is a hybrid algorithm and needs both an EC and a PQ key")
            }
            (false, KeyBytes::Hybrid { .. }) => {
                bail!("{algorithm:?} takes a single key, not an EC + PQ pair")
            }
        };
        Ok(match algorithm {
            Algorithm::P256 => {
                let (x, y) = p256_words(key)?;
                Self::P256(P256PublicMaterial { x, y })
            }
            Algorithm::Slhdsa => Self::Slhdsa(SlhDsaPublicMaterial {
                slhdsa: slhdsa_words(key)?,
            }),
            Algorithm::Mldsa => Self::Mldsa(MlDsa44PublicMaterial {
                mldsa: parse_mldsa44_public_key(key)?,
            }),
            Algorithm::Rsa2048 => Self::Rsa2048(Rsa2048PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::Rsa3072 => Self::Rsa3072(Rsa3072PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::Rsa4096 => Self::Rsa4096(Rsa4096PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::HybridP256Slhdsa => {
                let (x, y) = p256_words(key)?;
                Self::HybridP256Slhdsa(HybridP256SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa: slhdsa_words(pq.unwrap())?,
                })
            }
            Algorithm::HybridP256Mldsa => {
                let (x, y) = p256_words(key)?;
                Self::HybridP256Mldsa(HybridP256MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa: parse_mldsa44_public_key(pq.unwrap())?,
                })
            }
            Algorithm::P384 => {
                let (x, y) = p384_words(key)?;
                Self::P384(P384PublicMaterial { x, y })
            }
            Algorithm::HybridP384Slhdsa => {
                let (x, y) = p384_words(key)?;
                Self::HybridP384Slhdsa(HybridP384SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa: slhdsa_words(pq.unwrap())?,
                })
            }
            Algorithm::HybridP384Mldsa => {
                let (x, y) = p384_words(key)?;
                Self::HybridP384Mldsa(HybridP384MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa: parse_mldsa44_public_key(pq.unwrap())?,
                })
            }
        })
    }

    /// The firmware's SHA2-256 fingerprint of this key.
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        match self {
            Self::P256(m) => m.fingerprint_sha256(),
            Self::Slhdsa(m) => m.fingerprint_sha256(),
            Self::Rsa2048(m) => m.fingerprint_sha256(),
            Self::Rsa3072(m) => m.fingerprint_sha256(),
            Self::Rsa4096(m) => m.fingerprint_sha256(),
            Self::HybridP256Slhdsa(m) => m.fingerprint_sha256(),
            Self::Mldsa(m) => m.fingerprint_sha256(),
            Self::HybridP256Mldsa(m) => m.fingerprint_sha256(),
            Self::P384(m) => m.fingerprint_sha256(),
            Self::HybridP384Slhdsa(m) => m.fingerprint_sha256(),
            Self::HybridP384Mldsa(m) => m.fingerprint_sha256(),
        }
    }
}

/// A synthetic PKCS#1 `RSAPublicKey` with an `N`-byte modulus whose top bit
/// is set (so DER sign-pads it) and public exponent `e`. Test fixture only.
#[cfg(test)]
pub(crate) fn rsa_pkcs1_der<const N: usize>(e: &[u8]) -> Vec<u8> {
    let modulus: Vec<u8> = (0..N).map(|i| 0x80 | i as u8).collect();
    let mut n_int = alloc::vec![DER_INTEGER, 0x82, ((N + 1) >> 8) as u8, (N + 1) as u8, 0x00];
    n_int.extend_from_slice(&modulus);
    let mut e_int = alloc::vec![DER_INTEGER, e.len() as u8];
    e_int.extend_from_slice(e);
    let body_len = n_int.len() + e_int.len();
    let mut der = alloc::vec![DER_SEQUENCE, 0x82, (body_len >> 8) as u8, body_len as u8];
    der.extend(n_int);
    der.extend(e_int);
    der
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generated test public keys, shared with the CLI tests.
    const P256_SPKI_PEM: &str = include_str!("../testdata/keys/p256.pem");
    const P384_SPKI_PEM: &str = include_str!("../testdata/keys/p384.pem");
    const MLDSA44_SPKI_PEM: &str = include_str!("../testdata/keys/mldsa44.pem");

    /// The same SLH-DSA-SHA2-128s public key, as raw PEM and as SPKI PEM.
    const SLHDSA_RAW_PEM: &str = include_str!("../testdata/keys/slhdsa128s.raw.pem");
    const SLHDSA_SPKI_PEM: &str = include_str!("../testdata/keys/slhdsa128s.pem");

    /// Wraps a PKCS#1 key in an SPKI envelope with a dummy AlgorithmIdentifier.
    fn rsa_spki_der(pkcs1: &[u8]) -> Vec<u8> {
        let alg = [DER_SEQUENCE, 0x02, 0x05, 0x00];
        let bits_len = pkcs1.len() + 1;
        let mut bits = vec![
            DER_BIT_STRING,
            0x82,
            (bits_len >> 8) as u8,
            bits_len as u8,
            0x00,
        ];
        bits.extend_from_slice(pkcs1);
        let body_len = alg.len() + bits.len();
        let mut der = vec![DER_SEQUENCE, 0x82, (body_len >> 8) as u8, body_len as u8];
        der.extend_from_slice(&alg);
        der.extend(bits);
        der
    }

    #[test]
    fn test_hex_conversion() {
        let data = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex_str = to_hex(&data);
        assert_eq!(hex_str, "0123456789abcdef");
        assert_eq!(from_hex(&hex_str).unwrap(), data);
        assert_eq!(from_hex("0x0123456789abcdef").unwrap(), data);
    }

    #[test]
    fn test_decode_hex_or_base64() {
        assert_eq!(
            decode_hex_or_base64("AQIDBAU=").unwrap(),
            vec![1, 2, 3, 4, 5]
        );
        assert_eq!(
            decode_hex_or_base64("0102030405").unwrap(),
            vec![1, 2, 3, 4, 5]
        );
        assert!(decode_hex_or_base64("not valid!!").is_none());
    }

    #[test]
    fn test_le_words_packs_least_significant_word_first() {
        let be: [u8; 32] = core::array::from_fn(|i| i as u8);
        let words: [u32; 8] = le_words(&be);
        // The least significant 32 bits of the integer are its last four BE bytes.
        assert_eq!(words[0], 0x1c1d_1e1f);
        assert_eq!(words[7], 0x0001_0203);
        // Round-trips through the byte form used on the SIGC wire.
        assert_eq!(words_of(&le_bytes(&be)), words);

        // 48-byte (P-384) integers pack into twelve words the same way.
        let be: [u8; 48] = core::array::from_fn(|i| i as u8);
        let words: [u32; 12] = le_words(&be);
        assert_eq!(words[0], 0x2c2d_2e2f);
        assert_eq!(words[11], 0x0001_0203);
    }

    #[test]
    fn test_der_signature_left_pads_to_scalar_size() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x00ff } (the 0x00 is DER sign padding).
        let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xff];
        let (r, s) = parse_der_signature::<48>(&der).unwrap();
        assert_eq!(r[..47], [0u8; 47]);
        assert_eq!(r[47], 0x01);
        assert_eq!(s[..47], [0u8; 47]);
        assert_eq!(s[47], 0xff);
        // A 33-byte scalar fits a 48-byte field but not a 32-byte one.
        let mut long = vec![0x30, 0x26, 0x02, 0x21];
        long.extend_from_slice(&[0x7f; 33]);
        long.extend_from_slice(&[0x02, 0x01, 0x01]);
        assert!(parse_der_signature::<32>(&long).is_none());
        assert!(parse_der_signature::<48>(&long).is_some());
    }

    #[test]
    fn test_p256_key_parsing() {
        let mut raw_64 = vec![0x11u8; 32];
        raw_64.extend_from_slice(&[0x22u8; 32]);
        let (x, y) = parse_p256_public_key(&raw_64).unwrap();
        assert_eq!(x, [0x11u8; 32]);
        assert_eq!(y, [0x22u8; 32]);

        let mut raw_65 = vec![0x04u8];
        raw_65.extend_from_slice(&raw_64);
        assert_eq!(parse_p256_public_key(&raw_65).unwrap(), (x, y));

        // A real SPKI PEM: x starts 0x0580 24e0 (see the DER dump of the same key).
        let (x, _) = parse_p256_public_key(P256_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(x[..4], [0x07, 0xf9, 0xfa, 0x50]);

        // Trailing bytes after an otherwise valid SPKI DER are rejected.
        let mut spki_with_trailer = decode_pem(P256_SPKI_PEM.as_bytes()).unwrap();
        spki_with_trailer.push(0x00);
        assert!(parse_p256_public_key(&spki_with_trailer).is_err());

        // Arbitrary bytes containing 0x04 (such as a private key blob) are rejected.
        let mut stray_04 = vec![0x30, 0x50, 0x04];
        stray_04.extend_from_slice(&raw_64);
        assert!(parse_p256_public_key(&stray_04).is_err());

        // An SPKI with a 65-byte uncompressed point for another curve (secp256k1) is rejected.
        let mut wrong_curve = vec![
            0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
        ];
        wrong_curve.extend_from_slice(&raw_65);
        assert!(parse_p256_public_key(&wrong_curve).is_err());

        // A P-384 key is rejected, as PEM and as a 96-byte raw key.
        assert!(parse_p256_public_key(P384_SPKI_PEM.as_bytes()).is_err());
        assert!(parse_p256_public_key(&[0x11u8; P384_PUBLIC_KEY_LEN]).is_err());

        assert!(parse_p256_public_key(&[0u8; 8]).is_err());
    }

    #[test]
    fn test_p384_key_parsing() {
        let mut raw_96 = vec![0x11u8; 48];
        raw_96.extend_from_slice(&[0x22u8; 48]);
        let (x, y) = parse_p384_public_key(&raw_96).unwrap();
        assert_eq!(x, [0x11u8; 48]);
        assert_eq!(y, [0x22u8; 48]);

        let mut raw_97 = vec![0x04u8];
        raw_97.extend_from_slice(&raw_96);
        assert_eq!(parse_p384_public_key(&raw_97).unwrap(), (x, y));

        // A real SPKI PEM: x starts 0x31e7 ff3e (see the DER dump of the same key).
        let (x, _) = parse_p384_public_key(P384_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(x[..4], [0x31, 0xe7, 0xff, 0x3e]);

        // Trailing bytes after an otherwise valid SPKI DER are rejected.
        let mut spki_with_trailer = decode_pem(P384_SPKI_PEM.as_bytes()).unwrap();
        spki_with_trailer.push(0x00);
        assert!(parse_p384_public_key(&spki_with_trailer).is_err());

        // A P-256 key is rejected, as PEM and as a 64-byte raw key.
        assert!(parse_p384_public_key(P256_SPKI_PEM.as_bytes()).is_err());
        assert!(parse_p384_public_key(&raw_96[..P256_PUBLIC_KEY_LEN]).is_err());

        assert!(parse_p384_public_key(&raw_96[..95]).is_err());
        assert!(parse_p384_public_key(&[0u8; 8]).is_err());
    }

    #[test]
    fn test_mldsa44_key_parsing() {
        let raw_pk = vec![0x55u8; MLDSA44_PUBLIC_KEY_LEN];
        assert_eq!(parse_mldsa44_public_key(&raw_pk).unwrap()[0], 0x55);

        // Real SPKI shape: SEQUENCE { SEQUENCE { OID id-ml-dsa-44 }, BIT STRING { 0x00, key } }.
        let mut spki = vec![0x30, 0x82, 0x05, 0x32];
        spki.extend_from_slice(&[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ]);
        spki.extend_from_slice(&[0x03, 0x82, 0x05, 0x21, 0x00]);
        spki.extend_from_slice(&raw_pk);
        assert_eq!(parse_mldsa44_public_key(&spki).unwrap(), raw_pk[..]);

        assert!(parse_mldsa44_public_key(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_slhdsa_key_parsing_accepts_every_shipped_shape() {
        let from_raw_pem = parse_slhdsa128s_public_key(SLHDSA_RAW_PEM.as_bytes()).unwrap();
        let from_spki_pem = parse_slhdsa128s_public_key(SLHDSA_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(from_raw_pem, from_spki_pem);
        assert_eq!(from_raw_pem[..3], [0x5a, 0x7c, 0x1a]);
        assert_eq!(
            parse_slhdsa128s_public_key(&from_raw_pem).unwrap(),
            from_raw_pem
        );

        assert!(parse_slhdsa128s_public_key(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_rsa_key_parsing() {
        let pkcs1 = rsa_pkcs1_der::<384>(&RSA_PUBLIC_EXPONENT_F4);
        let n = parse_rsa_public_key::<384>(&pkcs1).unwrap();
        assert_eq!(n[0], 0x80);
        assert_eq!(n[383], 0x80 | 0x7f);

        // The same key wrapped in SPKI, and as PEM, parses identically.
        let spki = rsa_spki_der(&pkcs1);
        assert_eq!(parse_rsa_public_key::<384>(&spki).unwrap(), n);
        let pem = alloc::format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&spki)
        );
        assert_eq!(parse_rsa_public_key::<384>(pem.as_bytes()).unwrap(), n);

        // Wrong size for the requested arm, and an exponent the firmware cannot use.
        assert!(parse_rsa_public_key::<256>(&pkcs1).is_err());
        let e3 = rsa_pkcs1_der::<384>(&[0x03]);
        let err = parse_rsa_public_key::<384>(&e3).unwrap_err().to_string();
        assert!(err.contains("65537"), "{err}");
    }

    #[test]
    fn test_p256_signature_parsing() {
        let mut raw_sig = vec![0x33u8; 32];
        raw_sig.extend_from_slice(&[0x44u8; 32]);
        let (r, s) = parse_p256_signature(&raw_sig).unwrap();
        assert_eq!(r, [0x33u8; 32]);
        assert_eq!(s, [0x44u8; 32]);
    }

    #[test]
    fn test_der_signature_parsing() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x02 }, left-padded to 32 bytes each.
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let (r, s) = parse_p256_signature(&der).unwrap();
        assert_eq!(r[31], 0x01);
        assert_eq!(s[31], 0x02);
        assert_eq!(r[..31], [0u8; 31]);

        // A 33-byte sign-padded INTEGER is accepted and the pad dropped.
        let mut padded = vec![0x30, 0x26, 0x02, 0x21, 0x00];
        padded.extend_from_slice(&[0xff; 32]);
        padded.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert_eq!(parse_p256_signature(&padded).unwrap().0, [0xff; 32]);
    }

    #[test]
    fn test_p384_signature_parsing() {
        let mut raw_sig = vec![0x33u8; 48];
        raw_sig.extend_from_slice(&[0x44u8; 48]);
        let (r, s) = parse_p384_signature(&raw_sig).unwrap();
        assert_eq!(r, [0x33u8; 48]);
        assert_eq!(s, [0x44u8; 48]);

        // DER INTEGERs are left-padded to 48 bytes, and a sign pad is dropped.
        let mut der = vec![0x30, 0x36, 0x02, 0x31, 0x00];
        der.extend_from_slice(&[0xff; 48]);
        der.extend_from_slice(&[0x02, 0x01, 0x02]);
        let (r, s) = parse_p384_signature(&der).unwrap();
        assert_eq!(r, [0xff; 48]);
        assert_eq!(s[..47], [0u8; 47]);
        assert_eq!(s[47], 0x02);

        // A 49-byte scalar does not fit.
        let mut long = vec![0x30, 0x36, 0x02, 0x31];
        long.extend_from_slice(&[0x7f; 49]);
        long.extend_from_slice(&[0x02, 0x01, 0x01]);
        assert!(parse_p384_signature(&long).is_err());

        assert!(parse_p384_signature(&raw_sig[..P256_SIGNATURE_LEN]).is_err());
    }

    #[test]
    fn test_malformed_der_signature_is_rejected_not_panic() {
        // An INTEGER whose declared length runs off the end of the buffer.
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x7f, 0, 0, 0, 0]).is_err());
        // A second INTEGER whose length octet is missing entirely.
        assert!(parse_p256_signature(&[0x30, 0x04, 0x02, 0x01, 0x01, 0x02]).is_err());
        // Not a SEQUENCE at all.
        assert!(parse_p256_signature(&[0x02, 0x01, 0x01]).is_err());
        // A long-form length with an absurd octet count.
        assert!(parse_p256_signature(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_err());
    }

    #[test]
    fn test_mldsa44_signature_parsing() {
        let raw_sig = vec![0x66u8; MLDSA44_SIGNATURE_LEN];
        assert_eq!(parse_mldsa44_signature(&raw_sig).unwrap()[0], 0x66);
        assert!(parse_mldsa44_signature(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_key_material_matches_firmware_fingerprint() {
        // P-256: the fingerprint covers the little-endian words the device sees.
        let x: [u8; 32] = core::array::from_fn(|i| i as u8);
        let y: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let mut raw = x.to_vec();
        raw.extend_from_slice(&y);
        let km = KeyMaterial::parse(Algorithm::P256, KeyBytes::Single(&raw)).unwrap();
        let expected = P256PublicMaterial {
            x: le_words(&x),
            y: le_words(&y),
        };
        assert_eq!(km, KeyMaterial::P256(expected));

        // RSA: modulus kept big-endian to match V1 ImageDescriptor bytes on flash.
        let pkcs1 = rsa_pkcs1_der::<256>(&RSA_PUBLIC_EXPONENT_F4);
        let km = KeyMaterial::parse(Algorithm::Rsa2048, KeyBytes::Single(&pkcs1)).unwrap();
        let modulus = parse_rsa_public_key::<256>(&pkcs1).unwrap();
        assert_eq!(
            km.fingerprint_sha256(),
            Rsa2048PublicMaterial { modulus }.fingerprint_sha256()
        );
        let mut reversed = modulus;
        reversed.reverse();
        assert_ne!(
            km.fingerprint_sha256(),
            Rsa2048PublicMaterial { modulus: reversed }.fingerprint_sha256()
        );

        // Hybrid: EC + PQ parts feed one digest.
        let pq = [0x33u8; MLDSA44_PUBLIC_KEY_LEN];
        let km = KeyMaterial::parse(
            Algorithm::HybridP256Mldsa,
            KeyBytes::Hybrid { ec: &raw, pq: &pq },
        )
        .unwrap();
        assert_eq!(
            km.fingerprint_sha256(),
            HybridP256MlDsa44PublicMaterial {
                x: le_words(&x),
                y: le_words(&y),
                mldsa: pq,
            }
            .fingerprint_sha256()
        );
    }

    /// Expected fingerprints are SHA2-256 over the little-endian `x || y`
    /// (then the ML-DSA-44 key bytes for the hybrid), computed independently.
    #[test]
    fn test_p384_fingerprint_goldens() {
        let fingerprint = |algorithm, bytes| {
            to_hex(
                &KeyMaterial::parse(algorithm, bytes)
                    .unwrap()
                    .fingerprint_sha256(),
            )
        };
        let ec = P384_SPKI_PEM.as_bytes();
        assert_eq!(
            fingerprint(Algorithm::P384, KeyBytes::Single(ec)),
            "3edcc20f3fd178a47c33309250a8fb8c6385c2d1da004c521f6b768489860178"
        );
        let pq = MLDSA44_SPKI_PEM.as_bytes();
        assert_eq!(
            fingerprint(Algorithm::HybridP384Mldsa, KeyBytes::Hybrid { ec, pq }),
            "f9d4d9a2e3020b3b7b797a1a31d982702189ee6168868109346a38d90723b68f"
        );

        // A P-256 key is not a P-384 key.
        let p256 = P256_SPKI_PEM.as_bytes();
        assert!(KeyMaterial::parse(Algorithm::P384, KeyBytes::Single(p256)).is_err());
        assert!(
            KeyMaterial::parse(
                Algorithm::HybridP384Mldsa,
                KeyBytes::Hybrid { ec: p256, pq }
            )
            .is_err()
        );
    }

    #[test]
    fn test_key_material_rejects_wrong_arity() {
        let raw = [0x11u8; P256_PUBLIC_KEY_LEN];
        assert!(KeyMaterial::parse(Algorithm::HybridP256Mldsa, KeyBytes::Single(&raw)).is_err());
        assert!(
            KeyMaterial::parse(Algorithm::P256, KeyBytes::Hybrid { ec: &raw, pq: &raw }).is_err()
        );
    }
}
