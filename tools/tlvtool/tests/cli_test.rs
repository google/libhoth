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

//! Integration tests for the `tlvtool` command line interface.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Returns a [`Command`] for the built `tlvtool` binary.
fn tlvtool() -> Command {
    let r = runfiles::Runfiles::create().expect("failed to locate runfiles");
    Command::new(
        runfiles::rlocation!(r, "_main/tools/tlvtool/tlvtool").expect("tlvtool is not in the runfiles"),
    )
}

/// Runs `tlvtool` with `args` and returns stdout, or panics and shows stderr.
fn run(args: &[&str]) -> String {
    let out = tlvtool()
        .args(args)
        .output()
        .expect("failed to run tlvtool");
    assert!(
        out.status.success(),
        "`tlvtool {}` exited with {}:\n{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("tlvtool wrote non-UTF-8 to stdout")
}

const TEST_TEMPDIR: &str = "TEST_TMPDIR";

/// Runs `tlvtool` with `args`, requires it to fail, and returns stderr.
fn run_failing(args: &[&str]) -> String {
    let out = tlvtool()
        .args(args)
        .output()
        .expect("failed to run tlvtool");
    assert!(
        !out.status.success(),
        "`tlvtool {}` unexpectedly exited zero:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Writes `words` to a scratch file as little-endian TLV and returns its path.
fn write_words(name: &str, words: &[u32]) -> PathBuf {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set")).join(name);
    std::fs::write(&path, &bytes).expect("failed to write the record file");
    path
}

#[test]
fn test_inspect_reads_a_record_file() {
    let path = write_words(
        "inspect_input.bin",
        &[u32::from_le_bytes(*b"TEST"), 2, 0x1234_5678, 0x9abc_def0],
    );

    let report = run(&["inspect", path.to_str().unwrap()]);
    assert!(report.contains("Tag: 'TEST'"), "{report}");
    assert!(report.contains("TLV Structure Tree:"), "{report}");
}

#[test]
fn test_inspect_rejects_a_missing_file() {
    let stderr = run_failing(&["inspect", "/nonexistent/record.bin"]);
    assert!(stderr.contains("Failed to read"), "{stderr}");
}

const CONFIG_JSON: &str = r#"{
    "version": 1,
    "image_vendor": "VNDR",
    "image_family": "FAM",
    "fingerprints": [
        {
            "key_domain": "prod",
            "algorithm": "p256",
            "fingerprint": "0102030400000000000000000000000000000000000000000000000000000000"
        }
    ]
}"#;

/// Writes [`CONFIG_JSON`] to a scratch file and returns its path.
fn write_config(name: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set")).join(name);
    std::fs::write(&path, CONFIG_JSON).expect("failed to write the build config");
    path
}

#[test]
fn test_build_writes_the_output_file() {
    let config = write_config("build_emit.json");
    let out = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("build_emit.bin");

    let msg = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(msg.contains("successfully written"), "{msg}");
    assert!(
        !std::fs::read(&out).unwrap().is_empty(),
        "wrote an empty record"
    );
}

#[test]
fn test_build_prints_the_record_without_an_output_path() {
    let config = write_config("build_dump.json");

    let report = run(&["krr", "build", config.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
    assert!(report.contains("TLV Structure Tree:"), "{report}");
}

#[test]
fn test_build_rejects_a_bad_config() {
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("build_bad.json");
    std::fs::write(&config, "{ not json }").unwrap();

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("Failed to parse JSON config"), "{stderr}");
}

/// Generated test public keys, shared with the `tlvtool` unit tests.
const P256_SPKI_PEM: &str = include_str!("../testdata/keys/p256.pem");
const SLHDSA_RAW_PEM: &str = include_str!("../testdata/keys/slhdsa128s.raw.pem");

/// Writes the two real public keys to scratch and returns `(ec, pq)` paths.
fn write_public_keys(prefix: &str) -> (PathBuf, PathBuf) {
    let ec = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join(format!("{prefix}.ec.pem"));
    let pq = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join(format!("{prefix}.slhdsa.pem"));
    std::fs::write(&ec, P256_SPKI_PEM).unwrap();
    std::fs::write(&pq, SLHDSA_RAW_PEM).unwrap();
    (ec, pq)
}

#[test]
fn test_build_fingerprints_key_files_from_json() {
    let (ec, pq) = write_public_keys("build_keys");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [
                {{ "algorithm": "p256",   "key_file": "{ec}" }},
                {{ "algorithm": "slhdsa", "key_file": "{pq}" }},
                {{ "algorithm": "hybrid_p256_slhdsa", "key_domain": "rotr",
                   "key_files": {{ "ec": "{ec}", "pq": "{pq}" }} }}
            ] }}"#,
            ec = ec.display(),
            pq = pq.display()
        ),
    )
    .unwrap();

    let report = run(&["krr", "build", config.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
}

#[test]
fn test_build_rejects_key_file_arity_mismatch() {
    let (ec, pq) = write_public_keys("build_arity");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_arity.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [ {{ "algorithm": "p256",
                "key_files": {{ "ec": "{}", "pq": "{}" }} }} ] }}"#,
            ec.display(),
            pq.display()
        ),
    )
    .unwrap();

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("takes a single key"), "{stderr}");
}

/// Writes a one-fingerprint config with `entry` and returns its path.
fn write_key_config(name: &str, entry: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set")).join(name);
    std::fs::write(&path, format!(r#"{{ "fingerprints": [ {entry} ] }}"#)).unwrap();
    path
}

#[test]
fn test_build_requires_allow_test_keys_for_a_test_domain() {
    let (ec, _) = write_public_keys("build_testkey");
    let entry = format!(
        r#"{{ "algorithm": "p256", "key_domain": "test", "key_file": "{}" }}"#,
        ec.display()
    );
    let config = write_key_config("build_testkey.json", &entry);

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("--allow-test-keys"), "{stderr}");

    let report = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "--allow-test-keys",
    ]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
}

/// The fingerprint of [`P256_SPKI_PEM`], as the firmware computes it:
/// `SHA2-256(x || y)` over the little-endian coordinates `crypto.proto` stores.
///
/// Pinned from an independent SHA2-256 rather than from `tlvtool`'s own output,
/// so that a tool which fingerprinted the key differently from the device would
/// fail this test:
///
/// ```text
/// python3 -c "import base64,hashlib,sys; der=base64.b64decode(...);
///     pt=der[-65:]; print(hashlib.sha256(pt[1:33][::-1] + pt[33:][::-1]).hexdigest())"
/// ```
const P256_SPKI_PEM_FP: &str = "346a799be214c6e02ab65d86f2249b8ab249f1e68d8b4f789cda01fe797d9cb8";

#[test]
fn test_build_checks_an_expected_fingerprint() {
    let (ec, _) = write_public_keys("build_pinned");
    let config = |name: &str, expected: &str| {
        write_key_config(
            name,
            &format!(
                r#"{{ "algorithm": "p256", "key_file": "{}", "expected_fingerprint": "{expected}" }}"#,
                ec.display()
            ),
        )
    };

    let good = config("build_pinned_good.json", P256_SPKI_PEM_FP);
    let report = run(&["krr", "build", good.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");

    let bad = config("build_pinned_bad.json", &"11".repeat(32));
    let stderr = run_failing(&["krr", "build", bad.to_str().unwrap()]);
    assert!(stderr.contains("Fingerprint mismatch"), "{stderr}");
    // The error names the fingerprint the key really has, so the operator can
    // fix the config without reaching for a second tool.
    assert!(stderr.contains(P256_SPKI_PEM_FP), "{stderr}");
}

const P384_SPKI_PEM: &str = include_str!("../testdata/keys/p384.pem");
const MLDSA44_SPKI_PEM: &str = include_str!("../testdata/keys/mldsa44.pem");

/// Writes the P-384, ML-DSA-44 and SLH-DSA public keys to scratch and returns
/// their paths in that order.
fn write_p384_public_keys(prefix: &str) -> [PathBuf; 3] {
    [
        ("p384.pem", P384_SPKI_PEM),
        ("mldsa44.pem", MLDSA44_SPKI_PEM),
        ("slhdsa.pem", SLHDSA_RAW_PEM),
    ]
    .map(|(name, pem)| {
        let path = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
            .join(format!("{prefix}.{name}"));
        std::fs::write(&path, pem).unwrap();
        path
    })
}

#[test]
fn test_build_fingerprints_key_files_from_json_p384() {
    let [ec, mldsa, slhdsa] = write_p384_public_keys("build_keys_p384");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys_p384.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [
                {{ "algorithm": "p384", "key_file": "{ec}" }},
                {{ "algorithm": "hybrid_p384_slhdsa",
                   "key_files": {{ "ec": "{ec}", "pq": "{slhdsa}" }} }},
                {{ "algorithm": "hybrid_p384_mldsa", "key_domain": "rotr",
                   "key_files": {{ "ec": "{ec}", "pq": "{mldsa}" }} }}
            ] }}"#,
            ec = ec.display(),
            slhdsa = slhdsa.display(),
            mldsa = mldsa.display()
        ),
    )
    .unwrap();

    let out = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys_p384.bin");
    let msg = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(msg.contains("successfully written"), "{msg}");

    let bytes = std::fs::read(&out).unwrap();
    for tag in [b"KROT", b"P384", b"H+S3", b"M4P3"] {
        assert!(
            bytes.chunks_exact(4).any(|w| w == tag),
            "missing {:?} tag in built record",
            std::str::from_utf8(tag).unwrap()
        );
    }
}

/// The fingerprint of [`P384_SPKI_PEM`]: `SHA2-256(x || y)` over the
/// little-endian coordinates, computed independently of `tlvtool`:
///
/// ```text
/// python3 -c "import base64,hashlib,sys; der=base64.b64decode(...);
///     pt=der[-97:]; print(hashlib.sha256(pt[1:49][::-1] + pt[49:][::-1]).hexdigest())"
/// ```
const P384_SPKI_PEM_FP: &str = "3edcc20f3fd178a47c33309250a8fb8c6385c2d1da004c521f6b768489860178";

#[test]
fn test_build_checks_an_expected_fingerprint_p384() {
    let [ec, _, _] = write_p384_public_keys("build_pinned_p384");
    let config = |name: &str, expected: &str| {
        write_key_config(
            name,
            &format!(
                r#"{{ "algorithm": "p384", "key_file": "{}", "expected_fingerprint": "{expected}" }}"#,
                ec.display()
            ),
        )
    };

    let good = config("build_pinned_p384_good.json", P384_SPKI_PEM_FP);
    let report = run(&["krr", "build", good.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");

    let bad = config("build_pinned_p384_bad.json", &"11".repeat(32));
    let stderr = run_failing(&["krr", "build", bad.to_str().unwrap()]);
    assert!(stderr.contains("Fingerprint mismatch"), "{stderr}");
    assert!(stderr.contains(P384_SPKI_PEM_FP), "{stderr}");
}

/// Builds an unsigned record with `krr build` and returns its path.
fn build_unsigned(prefix: &str) -> PathBuf {
    let config = write_config(&format!("{}_config.json", prefix));
    let record = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join(format!("{}.unsigned", prefix));
    run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        record.to_str().unwrap(),
    ]);
    record
}

/// Signs `record` and writes the four artefacts `krr sign` expects.
///
/// Returns the paths in the order the command line takes them: EC public key,
/// ML-DSA public key, EC signature, ML-DSA signature.
fn write_key_material(prefix: &str, record: &Path) -> [PathBuf; 4] {
    let bytes = std::fs::read(record).expect("failed to read the unsigned record");
    let signed = tlvtool_test_signer::sign(&[0x2a; 32], &[0x5c; 32], &bytes);

    [
        ("ec.pub", signed.ec_public_key),
        ("mldsa.pub", signed.mldsa_public_key),
        ("ec.sig", signed.ec_signature),
        ("mldsa.sig", signed.mldsa_signature),
    ]
    .map(|(name, bytes)| {
        let path = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
            .join(format!("{}_{}", prefix, name));
        std::fs::write(&path, bytes).expect("failed to write key material");
        path
    })
}

/// Returns `krr sign` arguments for `record`, writing to `out` if given.
fn sign_args(record: &Path, keys: &[PathBuf; 4], out: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "krr".to_string(),
        "sign".to_string(),
        record.display().to_string(),
        "--ec-public-key".to_string(),
        keys[0].display().to_string(),
        "--mldsa-public-key".to_string(),
        keys[1].display().to_string(),
        "--ec-signature".to_string(),
        keys[2].display().to_string(),
        "--mldsa-signature".to_string(),
        keys[3].display().to_string(),
    ];
    if let Some(out) = out {
        args.push("-o".to_string());
        args.push(out.display().to_string());
    }
    args
}

#[test]
fn test_sign_writes_the_output_file() {
    let record = build_unsigned("sign_emit");
    let keys = write_key_material("sign_emit", &record);
    let signed = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("sign_emit.signed");

    let args = sign_args(&record, &keys, Some(&signed));
    let msg = run(&args.iter().map(String::as_str).collect::<Vec<_>>());

    assert!(msg.contains("successfully written"), "{msg}");
    assert!(msg.contains("Total Signed Size"), "{msg}");
    assert!(!std::fs::read(&signed).unwrap().is_empty());

    // The signed record must still inspect as a KRSD wrapping the original.
    let report = run(&["inspect", signed.to_str().unwrap()]);
    for tag in ["KRSD", "KROT", "SIGC"] {
        assert!(report.contains(&format!("Tag: '{tag}'")), "{report}");
    }
}

#[test]
fn test_sign_prints_the_record_without_an_output_path() {
    let record = build_unsigned("sign_dump");
    let keys = write_key_material("sign_dump", &record);

    let args = sign_args(&record, &keys, None);
    let report = run(&args.iter().map(String::as_str).collect::<Vec<_>>());

    assert!(report.contains("Tag: 'KRSD'"), "{report}");
    assert!(report.contains("Target RoT OTP FP"), "{report}");
}

/// Runs `krr sign` for `record` and returns stderr, requiring it to fail.
fn sign_failing(record: &Path, keys: &[PathBuf; 4], extra: &[&str]) -> String {
    let mut args = sign_args(record, keys, None);
    args.extend(extra.iter().map(|s| s.to_string()));
    run_failing(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn test_sign_rejects_a_bad_key_file() {
    let record = build_unsigned("sign_bad");
    let mut keys = write_key_material("sign_bad", &record);
    keys[0] = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("sign_bad_short.pub");
    std::fs::write(&keys[0], [0u8; 8]).unwrap();

    let stderr = sign_failing(&record, &keys, &[]);
    assert!(
        stderr.contains("Failed to attach hybrid signature"),
        "{stderr}"
    );
}

#[test]
fn test_sign_refuses_to_emit_an_unverifiable_record() {
    let record = build_unsigned("sign_unverifiable");
    let keys = write_key_material("sign_unverifiable", &record);

    // A well-formed signature over some other message: parsing succeeds, so
    // only real verification can catch it.
    let mut ec_signature = std::fs::read(&keys[2]).unwrap();
    ec_signature[0] ^= 0x01;
    std::fs::write(&keys[2], ec_signature).unwrap();

    let stderr = sign_failing(&record, &keys, &[]);
    assert!(
        stderr.contains("Refusing to emit an unverifiable record"),
        "{stderr}"
    );
    assert!(stderr.contains("ECDSA-P256"), "{stderr}");
}

#[test]
fn test_sign_rejects_an_unexpected_signing_authority() {
    let record = build_unsigned("sign_otp");
    let keys = write_key_material("sign_otp", &record);

    let stderr = sign_failing(
        &record,
        &keys,
        &["--expected-otp-fingerprint", &"11".repeat(32)],
    );
    assert!(stderr.contains("OTP fingerprint mismatch"), "{stderr}");
}
