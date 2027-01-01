use std::fs;
use std::path::PathBuf;

use cryptobom_ast_scanner::rules::Lang;
use cryptobom_ast_scanner::schema::ScanLimits;
use cryptobom_ast_scanner::{scan_path_with_stats, scan_source_with_meta};

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("cryptobom-rust-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn parses_all_four_languages_cleanly() {
    let cases = [
        (Lang::Python, "a.py", "import hashlib\nhashlib.md5(b'x')\n", "MD5"),
        (
            Lang::Java,
            "A.java",
            "import java.security.MessageDigest;\nclass A { void f() throws Exception { MessageDigest.getInstance(\"SHA-1\"); } }\n",
            "SHA-1",
        ),
        (
            Lang::Go,
            "a.go",
            "package main\nimport \"crypto/des\"\nfunc f() { _, _ = des.NewCipher(nil) }\n",
            "DES",
        ),
        (
            Lang::Cpp,
            "a.cpp",
            "#include <openssl/rc4.h>\nvoid f() { RC4(nullptr, 0, nullptr, nullptr); }\n",
            "RC4",
        ),
    ];

    for (lang, file, src, expected_algo) in cases {
        let (findings, has_err) = scan_source_with_meta(src, lang, file).expect("scan succeeds");
        assert!(!has_err, "unexpected parse error in {file}");
        assert!(
            findings.iter().any(|f| f.algorithm == expected_algo),
            "expected {expected_algo} in {file}, got {:?}",
            findings
        );
    }
}

#[test]
fn python_alias_variable_and_shadowing_precision() {
    let src = r#"
import hashlib as h
from hashlib import new as hnew

alg = "md5"
hnew(alg)
alg = "sha256"
hnew(alg)

def shadowed(h):
    h.md5(b"not-hashlib")

def real_call():
    h.sha1(b"x")
"#;
    let (findings, has_err) = scan_source_with_meta(src, Lang::Python, "alias.py").unwrap();
    assert!(!has_err);
    let algos: Vec<_> = findings
        .iter()
        .filter(|f| f.category != "library-import")
        .map(|f| (f.algorithm.as_str(), f.line))
        .collect();
    assert!(
        algos.contains(&("MD5", 6)),
        "missing aliased MD5: {algos:?}"
    );
    assert!(
        algos.contains(&("SHA-256", 8)),
        "missing reassigned SHA-256: {algos:?}"
    );
    assert!(
        algos.contains(&("SHA-1", 14)),
        "missing aliased SHA-1: {algos:?}"
    );
    assert!(
        !algos.iter().any(|(a, ln)| *a == "MD5" && *ln == 11),
        "shadowed parameter falsely reported: {algos:?}"
    );
}

#[test]
fn python_aes_modes_and_bytes_key_sizes() {
    let src = r#"
from Crypto.Cipher import AES
AES.new(b"0123456789abcdef", AES.MODE_ECB)
AES.new(b"0123456789abcdef0123456789abcdef", AES.MODE_GCM)
AES.new(b"\x00" * 24, AES.MODE_CBC)
"#;
    let (findings, _) = scan_source_with_meta(src, Lang::Python, "aes.py").unwrap();
    let modes: Vec<_> = findings
        .iter()
        .filter(|f| f.category != "library-import")
        .map(|f| (f.algorithm.as_str(), f.key_size, f.category.as_str()))
        .collect();
    assert!(
        modes.contains(&("AES-ECB", Some(128), "weak-config")),
        "{modes:?}"
    );
    assert!(
        modes.contains(&("AES-GCM", Some(256), "inventory")),
        "{modes:?}"
    );
    assert!(modes.contains(&("AES-CBC", None, "inventory")), "{modes:?}");
}

#[test]
fn java_receiver_validation_and_rsa_key_sizes() {
    let src = r#"
import java.security.KeyPairGenerator;
class K {
    void f() throws Exception {
        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA");
        weak.initialize(1024);
        KeyPairGenerator ok = KeyPairGenerator.getInstance("RSA");
        ok.initialize(2048);
        KeyPairGenerator ok4 = KeyPairGenerator.getInstance("RSA");
        ok4.initialize(4096);
        String algo = "DES";
        javax.crypto.Cipher.getInstance(algo);
        OtherClass.getInstance("DES");
    }
}
"#;
    let (findings, has_err) = scan_source_with_meta(src, Lang::Java, "K.java").unwrap();
    assert!(!has_err);
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "java-keysize" && f.key_size == Some(1024)));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "java-keysize-inventory"
            && f.algorithm == "RSA"
            && f.key_size == Some(2048)));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "java-keysize-inventory"
            && f.algorithm == "RSA"
            && f.key_size == Some(4096)));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "java-des" && f.line == 12));
    assert!(
        !findings.iter().any(|f| f.line == 13),
        "unrelated receiver must not match: {findings:?}"
    );
}

#[test]
fn go_alias_aes_keysize_and_tls10_detection() {
    let src = r#"
package main
import (
    myaes "crypto/aes"
    "crypto/cipher"
    "crypto/tls"
)
func f() {
    block, _ := myaes.NewCipher(make([]byte, 32))
    _, _ = cipher.NewGCM(block)
    _ = &tls.Config{MinVersion: tls.VersionTLS10}
}
"#;
    let (findings, has_err) = scan_source_with_meta(src, Lang::Go, "g.go").unwrap();
    assert!(!has_err);
    assert!(findings
        .iter()
        .any(|f| f.algorithm == "AES" && f.key_size == Some(256)));
    assert!(findings
        .iter()
        .any(|f| f.algorithm == "AES-GCM" && f.key_size == Some(256)));
    assert!(findings.iter().any(|f| f.rule_id == "go-old-tls"));
}

#[test]
fn comments_and_printed_strings_are_not_reported() {
    let src = r#"
# hashlib.md5(b"comment")
print("hashlib.sha1(b'string')")
"#;
    let (findings, has_err) = scan_source_with_meta(src, Lang::Python, "fp.py").unwrap();
    assert!(!has_err);
    assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
}

#[test]
fn malformed_source_marks_scan_incomplete_and_preserves_findings() {
    let dir = temp_dir("malformed");
    fs::write(
        dir.join("bad.py"),
        "import hashlib\nhashlib.md5(b'x')\ndef broken(:\n",
    )
    .unwrap();
    let report = scan_path_with_stats(&dir, &ScanLimits::default()).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(report.scan_status, "incomplete");
    assert_eq!(report.scan_completeness.parse_errors.len(), 1);
    assert!(report.findings.iter().any(|f| f.algorithm == "MD5"));
}

#[test]
fn invalid_utf8_and_oversized_files_mark_incomplete() {
    let dir = temp_dir("limits");
    fs::write(dir.join("bad_utf8.py"), [0xff, 0xfe, 0x80]).unwrap();
    fs::write(dir.join("big.py"), "x = 1\n".repeat(100)).unwrap();
    fs::write(dir.join("ok.py"), "import hashlib\nhashlib.sha256(b'a')\n").unwrap();

    let limits = ScanLimits {
        max_file_bytes: 128,
        ..ScanLimits::default()
    };
    let report = scan_path_with_stats(&dir, &limits).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(report.scan_status, "incomplete");
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("invalid-utf8")));
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("oversized")));
    assert_eq!(report.scanned_files, 1);
}

#[test]
fn max_total_bytes_max_source_files_and_max_depth_enforced() {
    let dir = temp_dir("bounds");
    fs::write(dir.join("a.py"), "import hashlib\nhashlib.md5(b'a')\n").unwrap();
    fs::write(dir.join("b.py"), "import hashlib\nhashlib.md5(b'b')\n").unwrap();
    fs::create_dir_all(dir.join("d1/d2")).unwrap();
    fs::write(
        dir.join("d1/d2/c.py"),
        "import hashlib\nhashlib.md5(b'c')\n",
    )
    .unwrap();

    let limits = ScanLimits {
        max_source_files: 1,
        max_depth: 1,
        ..ScanLimits::default()
    };
    let report = scan_path_with_stats(&dir, &limits).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(report.scan_status, "incomplete");
    assert_eq!(report.scanned_files, 1);
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("exceeds-max-depth")));
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("exceeds-max-source-files")));
}

#[test]
fn aggregate_total_bytes_and_visited_entries_limits_enforced() {
    let dir = temp_dir("aggregate-bounds");
    // 60 bytes invalid UTF-8 + 60 bytes valid Python with max_total_bytes = 80
    let mut bad = vec![0xffu8; 60];
    bad[0] = b'#';
    fs::write(dir.join("01_bad.py"), &bad).unwrap();
    fs::write(
        dir.join("02_valid.py"),
        "import hashlib\nhashlib.md5(b'012345678901234567890123456789')\n",
    )
    .unwrap();

    let report = scan_path_with_stats(
        &dir,
        &ScanLimits {
            max_total_bytes: 80,
            ..ScanLimits::default()
        },
    )
    .unwrap();
    assert_eq!(report.scan_status, "incomplete");
    assert!(
        report.scan_completeness.total_bytes_read >= 60,
        "invalid UTF-8 bytes must count toward total budget: {}",
        report.scan_completeness.total_bytes_read
    );
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("invalid-utf8")));
    assert!(report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("exceeds-max-total-bytes") || s.reason.contains("oversized")));

    let entry_report = scan_path_with_stats(
        &dir,
        &ScanLimits {
            max_visited_entries: 1,
            ..ScanLimits::default()
        },
    )
    .unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(entry_report.scan_status, "incomplete");
    assert!(entry_report
        .scan_completeness
        .skipped_files
        .iter()
        .any(|s| s.reason.contains("exceeds-max-visited-entries")));
}

#[test]
fn rejects_zero_resource_limits() {
    let dir = temp_dir("zero-limits");
    fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    let cases = [
        ScanLimits {
            max_file_bytes: 0,
            ..ScanLimits::default()
        },
        ScanLimits {
            max_total_bytes: 0,
            ..ScanLimits::default()
        },
        ScanLimits {
            max_visited_entries: 0,
            ..ScanLimits::default()
        },
        ScanLimits {
            max_source_files: 0,
            ..ScanLimits::default()
        },
        ScanLimits {
            max_depth: 0,
            ..ScanLimits::default()
        },
    ];
    for lim in cases {
        assert!(scan_path_with_stats(&dir, &lim).is_err());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nonexistent_root_reports_incomplete_instead_of_panic() {
    let missing = std::env::temp_dir().join(format!(
        "cryptobom-definitely-missing-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&missing);
    let report = scan_path_with_stats(&missing, &ScanLimits::default()).unwrap();
    assert_eq!(report.scan_status, "incomplete");
    assert_eq!(report.scanned_files, 0);
    assert!(!report.scan_completeness.skipped_files.is_empty());
}

#[test]
fn pqc_and_x25519_inventory_detection_across_languages() {
    let py = "import oqs\nfrom cryptography.hazmat.primitives.asymmetric import x25519\noqs.KeyEncapsulation('ML-KEM-768')\nx25519.X25519PrivateKey.generate()\n";
    let (py_f, py_err) = scan_source_with_meta(py, Lang::Python, "pqc.py").unwrap();
    assert!(!py_err);
    assert!(py_f
        .iter()
        .any(|f| f.algorithm == "ML-KEM-768" && f.category == "post-quantum"));
    assert!(py_f
        .iter()
        .any(|f| f.algorithm == "X25519" && f.category == "quantum-vulnerable"));

    let go = "package main\nimport (\"crypto/ecdh\"; \"crypto/mlkem\")\nfunc f() { _ = ecdh.X25519(); _, _ = mlkem.GenerateKey768() }\n";
    let (go_f, go_err) = scan_source_with_meta(go, Lang::Go, "pqc.go").unwrap();
    assert!(!go_err);
    assert!(go_f
        .iter()
        .any(|f| f.algorithm == "ML-KEM-768" && f.category == "post-quantum"));
    assert!(go_f
        .iter()
        .any(|f| f.algorithm == "X25519" && f.category == "quantum-vulnerable"));
}

#[test]
fn external_symlink_is_not_followed_when_supported() {
    let dir = temp_dir("symlink-root");
    let outside = temp_dir("symlink-outside");
    let target = outside.join("secret.py");
    fs::write(&target, "import hashlib\nhashlib.md5(b'secret')\n").unwrap();
    let link = dir.join("link.py");

    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&target, &link).is_ok();

    if created {
        let report = scan_path_with_stats(&dir, &ScanLimits::default()).unwrap();
        assert_eq!(report.scan_status, "incomplete");
        assert!(
            report.findings.is_empty(),
            "external symlink must not be scanned"
        );
        assert!(report
            .scan_completeness
            .skipped_files
            .iter()
            .any(|s| s.reason.contains("symlink") || s.reason.contains("outside-scan-root")));
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}
