use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use tar::{Builder, EntryType, Header};

const TEST_DB: &str = r#"{
  "signatures": [
    {"id":"TEST_AES_SBOX","algorithm":"AES","type":"constant","pattern_hex":"637c777bf26b6fc5","severity":"info","description":"AES S-box start bytes"},
    {"id":"TEST_SHA256_H0","algorithm":"SHA-256","type":"constant","pattern_hex":"6a09e667","severity":"high","description":"SHA-256 initial constant"},
    {"id":"TEST_RSA_OID","algorithm":"RSA","type":"constant","pattern_hex":"2a864886f70d010101","severity":"warning","description":"RSA OID bytes"}
  ],
  "symbols": [
    {"id":"TEST_AES_KEY_SYMBOL","algorithm":"AES","symbol":"AES_set_encrypt_key","severity":"warning"}
  ]
}"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "cbom-scanner-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_db(dir: &Path) {
    fs::write(dir.join("signatures.json"), TEST_DB).unwrap();
}

fn run_scanner(dir: &Path, args: &[&str]) -> Output {
    let exe = std::env::var("CARGO_BIN_EXE_binary-signature-engine")
        .unwrap_or_else(|_| "binary-signature-engine".to_string());
    Command::new(exe)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run binary-signature-engine")
}

fn parse_findings(output: &Output) -> Vec<serde_json::Value> {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not a JSON array: {}; stdout={:?}; stderr={:?}",
            e,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn normalized(path: &str) -> String {
    path.replace('\\', "/")
}

fn aes_payload_at(prefix_len: usize) -> Vec<u8> {
    let mut data = vec![0xFFu8; prefix_len];
    data.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    data.extend_from_slice(&[0x00u8; 8]);
    data
}

fn sha256_payload_at(prefix_len: usize) -> Vec<u8> {
    let mut data = vec![0xFFu8; prefix_len];
    data.extend_from_slice(&hex::decode("6a09e667").unwrap());
    data.extend_from_slice(&[0x00u8; 8]);
    data
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_path(path).unwrap();
        builder.append(&header, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

const BOM_JSON: &str = "{\"signatures\": [{\"id\": \"BOM_TEST_AES\", \"algorithm\": \"AES\", \"type\": \"constant\", \"pattern_hex\": \"637c777bf26b6fc5\", \"severity\": \"info\", \"description\": \"AES S-box start bytes\"}], \"symbols\": []}";

#[test]
fn cli_bom_json_with_bom_loads_successfully() {
    let dir = TempDir::new("bom-test");
    write_db(dir.path());

    // Create sample.bin so the scanner has something to scan
    let sample = aes_payload_at(32);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    // Create a signatures.json with BOM (EF BB BF) followed by valid JSON
    let bom_db_path = dir.path().join("signatures_bom.json");
    let mut bom_db: Vec<u8> = vec![0xEF, 0xBB, 0xBF]; // UTF-8 BOM
    bom_db.extend_from_slice(BOM_JSON.as_bytes());
    fs::write(&bom_db_path, &bom_db).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", &bom_db_path.to_string_lossy().into_owned()],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert!(
        findings.iter().any(|f| f["matched_signature"].as_str() == Some("BOM_TEST_AES")),
        "BOM-prefixed database should load successfully; findings: {findings:?}"
    );
}

#[test]
fn cli_bom_json_without_bom_loads_successfully() {
    let dir = TempDir::new("bom-test-no-bom");
    write_db(dir.path());

    // Create sample.bin so the scanner has something to scan
    let sample = aes_payload_at(32);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert!(
        findings.iter().any(|f| f["matched_signature"].as_str() == Some("TEST_AES_SBOX")),
        "Plain JSON without BOM should load successfully"
    );
}

#[test]
fn cli_invalid_json_still_fails_cleanly() {
    let dir = TempDir::new("invalid-bom-test");
    write_db(dir.path());

    // Create sample.bin so the scanner has something to scan
    let sample = aes_payload_at(32);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    // Create a signatures.json with BOM + invalid JSON at a known path
    let bad_db_path = dir.path().join("bad_signatures.json");
    let mut bad_db: Vec<u8> = vec![0xEF, 0xBB, 0xBF]; // BOM + invalid JSON
    bad_db.extend_from_slice(" { invalid json } ".as_bytes());
    fs::write(&bad_db_path, &bad_db).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", &bad_db_path.to_string_lossy().into_owned()],
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "Invalid JSON with BOM should fail; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("reading signature db") || stderr.contains("parsing signature db"),
        "Expected error about signature db; got: {stderr}"
    );
}

#[test]
fn cli_repository_signature_db_loads_successfully() {
    let dir = TempDir::new("repo-db-test");
    write_db(dir.path());

    // Create sample.bin so the scanner has something to scan
    let sample = aes_payload_at(32);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert!(
        findings.iter().any(|f| f["matched_signature"].as_str() == Some("TEST_AES_SBOX")),
        "Repository signatures.json should load successfully"
    );
}

#[test]
fn cli_reports_findings_for_binary_input() {
    let dir = TempDir::new("findings");
    write_db(dir.path());

    let mut sample = vec![0xFFu8; 16];
    sample.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    sample.extend_from_slice(&[0x00u8; 8]);
    sample.extend_from_slice(&hex::decode("6a09e667").unwrap());
    sample.extend_from_slice(&[0xAAu8; 8]);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", "signatures.json"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "stderr: {}", String::from_utf8_lossy(&output.stderr));

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 2);

    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["algorithm"], "AES");
    assert_eq!(findings[0]["severity"], "info");
    assert_eq!(findings[0]["offset"], "0x10");
    assert_eq!(findings[0]["source_type"], "binary");
    assert_eq!(findings[0]["confidence"], "high");
    assert_eq!(findings[0]["scanner"], "binary-signature-engine");
    assert_eq!(findings[0]["file_path"], "sample.bin");
    assert!(findings[0].get("layer_id").is_none());

    assert_eq!(findings[1]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[1]["algorithm"], "SHA-256");
    assert_eq!(findings[1]["offset"], "0x20");
    assert_eq!(findings[1]["source_type"], "binary");
}

#[test]
fn cli_writes_findings_to_output_file() {
    let dir = TempDir::new("output-file");
    write_db(dir.path());
    let sample = aes_payload_at(16);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &["-i", "sample.bin", "-s", "signatures.json", "-o", "findings.json"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[ok] 1 findings written to findings.json"),
        "stderr: {stderr}"
    );

    let written: Vec<serde_json::Value> = serde_json::from_str(
        &fs::read_to_string(dir.path().join("findings.json")).unwrap(),
    ).unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(written[0]["offset"], "0x10");
}

#[test]
fn cli_reports_no_findings_for_clean_and_empty_inputs() {
    let dir = TempDir::new("clean-empty");
    write_db(dir.path());
    fs::write(dir.path().join("clean.bin"), vec![0xFFu8; 64]).unwrap();
    fs::write(dir.path().join("empty.bin"), b"").unwrap();

    for name in ["clean.bin", "empty.bin"] {
        let output = run_scanner(
            dir.path(),
            &["--input", name, "--signatures", "signatures.json"],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "[]"
        );
        assert!(parse_findings(&output).is_empty());
    }
}

#[test]
fn cli_missing_input_fails_with_error_exit_code() {
    let dir = TempDir::new("missing-input");
    write_db(dir.path());

    let output = run_scanner(
        dir.path(),
        &["--input", "does-not-exist.bin", "--signatures", "signatures.json"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("input not found: does-not-exist.bin"),
        "stderr: {stderr}"
    );
}

#[test]
fn cli_missing_and_malformed_signature_databases_fail_cleanly() {
    let dir = TempDir::new("bad-db");
    let sample = aes_payload_at(16);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();
    fs::write(dir.path().join("invalid.json"), "{ not json").unwrap();
    fs::write(
        dir.path().join("incomplete.json"),
        r#"{"signatures":[{"id":"X","algorithm":"AES","type":"constant","severity":"info"}]"#,
    ).unwrap();
    fs::write(dir.path().join("no-signatures.json"), r#"{"symbols":[]}"#).unwrap();

    let cases = [
        ("missing.json", "reading signature db"),
        ("invalid.json", "parsing signature db"),
        ("incomplete.json", "parsing signature db"),
        ("no-signatures.json", "parsing signature db"),
    ];
    for (db, expected_error) in cases {
        let output = run_scanner(dir.path(), &["--input", "sample.bin", "--signatures", db]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{db}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "{db} produced stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_error),
            "{db}: unexpected stderr: {stderr}"
        );
    }
}