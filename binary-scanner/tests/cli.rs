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
        let dir =
            std::env::temp_dir().join(format!("cbom-scanner-{}-{}-{}", tag, std::process::id(), n));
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

fn normalized(path: &str) -> String {
    path.replace('\\', "/")
}

fn append_tar_entry<W: Write>(builder: &mut Builder<W>, path: &str, data: &[u8]) {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    let name = path.as_bytes();
    assert!(
        name.len() < header.as_old().name.len(),
        "tar entry name too long: {path}"
    );
    // Raw name copy so tests can exercise traversal paths that Builder::append_data may reject.
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_cksum();
    builder.append(&header, data).unwrap();
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for (path, data) in entries {
        append_tar_entry(&mut builder, path, data);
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
        &[
            "--input",
            "sample.bin",
            "--signatures",
            &bom_db_path.to_string_lossy(),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert!(
        findings
            .iter()
            .any(|f| f["matched_signature"].as_str() == Some("BOM_TEST_AES")),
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
        findings
            .iter()
            .any(|f| f["matched_signature"].as_str() == Some("TEST_AES_SBOX")),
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
        &[
            "--input",
            "sample.bin",
            "--signatures",
            &bad_db_path.to_string_lossy(),
        ],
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
        findings
            .iter()
            .any(|f| f["matched_signature"].as_str() == Some("TEST_AES_SBOX")),
        "Repository signatures.json should load successfully"
    );
}

#[test]
fn cli_reports_findings_for_binary_input() {
    let dir = TempDir::new("findings");
    write_db(dir.path());

    let mut sample = vec![0xFFu8; 16];
    sample.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap()); // 0x10
    sample.extend_from_slice(&[0x00u8; 8]);
    sample.extend_from_slice(&hex::decode("6a09e667").unwrap()); // 0x20
    sample.extend_from_slice(&[0xAAu8; 8]);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "sample.bin", "--signatures", "signatures.json"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 2);

    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["algorithm"], "AES");
    assert_eq!(findings[0]["severity"], "info");
    assert_eq!(findings[0]["offset"], "0x10");
    assert_eq!(findings[0]["source_type"], "binary");
    assert_eq!(findings[0]["confidence"], "high");
    assert_eq!(findings[0]["scanner"], "binary-signature-engine");
    assert_eq!(
        findings[0]["evidence"],
        "matched constant bytes 637c777bf26b6fc5"
    );
    assert_eq!(findings[0]["file_path"], "sample.bin");
    assert!(findings[0].get("layer_id").is_none());

    assert_eq!(findings[1]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[1]["algorithm"], "SHA-256");
    assert_eq!(findings[1]["offset"], "0x20");
    assert_eq!(findings[1]["source_type"], "binary");

    assert!(
        findings.iter().all(|finding| {
            finding["scanner"].as_str() == Some("binary-signature-engine")
                && finding["confidence"].as_str() == Some("high")
                && finding["offset"].is_string()
                && finding.get("layer_id").is_none()
        }),
        "plain-file findings should report scanner, confidence and offset without layer_id: {findings:?}"
    );
}

#[test]
fn cli_writes_findings_to_output_file() {
    let dir = TempDir::new("output-file");
    write_db(dir.path());
    let sample = aes_payload_at(16);
    fs::write(dir.path().join("sample.bin"), &sample).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "-i",
            "sample.bin",
            "-s",
            "signatures.json",
            "-o",
            "findings.json",
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[ok] 1 findings written to findings.json"),
        "stderr: {stderr}"
    );

    let written: Vec<serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(dir.path().join("findings.json")).unwrap())
            .unwrap();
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
        assert!(
            output.stderr.is_empty(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "[]");
        assert!(parse_findings(&output).is_empty());
    }
}

#[test]
fn cli_missing_input_fails_with_error_exit_code() {
    let dir = TempDir::new("missing-input");
    write_db(dir.path());

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "does-not-exist.bin",
            "--signatures",
            "signatures.json",
        ],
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
    )
    .unwrap();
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

#[test]
fn cli_scans_directory_recursively_and_skips_text_and_empty_files() {
    let dir = TempDir::new("dir-scan");
    write_db(dir.path());

    let input = dir.path().join("input");
    fs::create_dir_all(input.join("nested")).unwrap();
    fs::write(input.join("nested").join("app.bin"), aes_payload_at(4)).unwrap();
    fs::write(input.join("clean.bin"), vec![0xFFu8; 32]).unwrap();
    fs::write(input.join("empty.bin"), b"").unwrap();

    // Text file that embeds the raw pattern bytes is still treated as text and skipped.
    let mut text = vec![b'A'; 128];
    text.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    text.extend_from_slice(&[b'B'; 256]);
    fs::write(input.join("notes.txt"), &text).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "input", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x4");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("input/nested/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_scans_plain_tar_archive() {
    let dir = TempDir::new("plain-tar");
    write_db(dir.path());

    let payload = aes_payload_at(4);
    let tar_bytes = build_tar(&[
        ("bin/tool.bin", payload.as_slice()),
        ("readme.txt", b"plain text documentation"),
    ]);
    fs::write(dir.path().join("bundle.tar"), tar_bytes).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "bundle.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x4");
    assert_eq!(findings[0]["source_type"], "container_layer");
    assert_eq!(findings[0]["layer_id"], "tar");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("bin/tool.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_scans_docker_layer_tar_archives() {
    let dir = TempDir::new("layer-tar");
    write_db(dir.path());

    let lib_a = aes_payload_at(8);
    let lib_b = sha256_payload_at(12);
    let layer_a = build_tar(&[("usr/lib/liba.so", lib_a.as_slice())]);
    let layer_b = build_tar(&[("usr/lib/libb.so", lib_b.as_slice())]);
    let outer = build_tar(&[
        ("layer_a/layer.tar", layer_a.as_slice()),
        ("layer_b/layer.tar", layer_b.as_slice()),
    ]);
    fs::write(dir.path().join("image.tar"), outer).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut findings = parse_findings(&output);
    assert_eq!(findings.len(), 2);
    findings.sort_by(|a, b| {
        a["layer_id"]
            .as_str()
            .unwrap()
            .cmp(b["layer_id"].as_str().unwrap())
    });

    assert_eq!(findings[0]["layer_id"], "layer_a");
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x8");
    assert_eq!(findings[0]["source_type"], "container_layer");
    let path_a = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        path_a.ends_with("usr/lib/liba.so"),
        "unexpected file_path: {path_a}"
    );

    assert_eq!(findings[1]["layer_id"], "layer_b");
    assert_eq!(findings[1]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[1]["offset"], "0xC");
    assert_eq!(findings[1]["source_type"], "container_layer");
    let path_b = normalized(findings[1]["file_path"].as_str().unwrap());
    assert!(
        path_b.ends_with("usr/lib/libb.so"),
        "unexpected file_path: {path_b}"
    );
}

#[test]
fn cli_skips_parent_traversal_entries_in_plain_tar() {
    let dir = TempDir::new("plain-tar-escape");
    write_db(dir.path());

    let escape_name = format!("cbom-escape-plain-{}.bin", std::process::id());
    let escape_path = std::env::temp_dir().join(&escape_name);
    let _ = fs::remove_file(&escape_path);

    let malicious_path = format!("../{escape_name}");
    let malicious_payload = aes_payload_at(4);
    let safe_payload = sha256_payload_at(8);
    let tar_bytes = build_tar(&[
        (malicious_path.as_str(), malicious_payload.as_slice()),
        ("safe/app.bin", safe_payload.as_slice()),
    ]);
    fs::write(dir.path().join("malicious.tar"), tar_bytes).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "malicious.tar",
            "--signatures",
            "signatures.json",
        ],
    );
    let escaped_exists = escape_path.exists();
    let _ = fs::remove_file(&escape_path);

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !escaped_exists,
        "tar entry escaped the extraction directory: {}",
        escape_path.display()
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("skipping unsafe tar entry"),
        "stderr: {stderr}"
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[0]["offset"], "0x8");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("safe/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_skips_parent_traversal_entries_in_docker_layer_tar() {
    let dir = TempDir::new("layer-tar-escape");
    write_db(dir.path());

    let escape_name = format!("cbom-escape-layer-{}.bin", std::process::id());
    let escape_path = std::env::temp_dir().join(&escape_name);
    let _ = fs::remove_file(&escape_path);

    let malicious_path = format!("../../{escape_name}");
    let malicious_payload = aes_payload_at(4);
    let safe_payload = aes_payload_at(8);
    let layer = build_tar(&[
        (malicious_path.as_str(), malicious_payload.as_slice()),
        ("lib/safe.so", safe_payload.as_slice()),
    ]);
    let outer = build_tar(&[("layer_x/layer.tar", layer.as_slice())]);
    fs::write(dir.path().join("image.tar"), outer).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    let escaped_exists = escape_path.exists();
    let _ = fs::remove_file(&escape_path);

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !escaped_exists,
        "layer tar entry escaped the extraction directory: {}",
        escape_path.display()
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("skipping unsafe layer entry"),
        "stderr: {stderr}"
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["layer_id"], "layer_x");
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x8");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("lib/safe.so"),
        "unexpected file_path: {file_path}"
    );
}

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn layer_digest(prefix: &str) -> String {
    format!("{prefix}{}", "0".repeat(64 - prefix.len()))
}

fn build_oci_archive(layers: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
    let manifest_hex = "f".repeat(64);
    let config_hex = "0".repeat(64);
    let layers_json = layers
        .iter()
        .map(|(hex, blob)| {
            let size = blob.map_or(0, |data| data.len());
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:{hex}","size":{size}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{config_hex}","size":2}},"layers":[{layers_json}]}}"#
    );
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_hex}","size":{}}}]}}"#,
        manifest.len()
    );
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("index.json".to_string(), index.into_bytes()),
        (
            format!("blobs/sha256/{manifest_hex}"),
            manifest.into_bytes(),
        ),
    ];
    for (hex, blob) in layers {
        if let Some(blob) = blob {
            entries.push((format!("blobs/sha256/{hex}"), blob.to_vec()));
        }
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(path, data)| (path.as_str(), data.as_slice()))
        .collect();
    build_tar(&refs)
}

#[test]
fn cli_scans_oci_archive_with_gzip_layer() {
    let dir = TempDir::new("oci-gzip");
    write_db(dir.path());
    let layer_hex = layer_digest("0123456789ab");
    let payload = aes_payload_at(8);
    let layer_tar = build_tar(&[("usr/lib/liba.so", payload.as_slice())]);
    let gz = gzip_compress(&layer_tar);
    let oci = build_oci_archive(&[(&layer_hex, Some(gz.as_slice()))]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["source_type"], "container_layer");
    assert_eq!(findings[0]["layer_id"], "0123456789ab");
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x8");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("usr/lib/liba.so"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_scans_oci_archive_with_uncompressed_layer() {
    let dir = TempDir::new("oci-plain");
    write_db(dir.path());
    let layer_hex = layer_digest("abcdef012345");
    let payload = aes_payload_at(8);
    let layer_tar = build_tar(&[("usr/lib/liba.so", payload.as_slice())]);
    let oci = build_oci_archive(&[(&layer_hex, Some(layer_tar.as_slice()))]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["source_type"], "container_layer");
    assert_eq!(findings[0]["layer_id"], "abcdef012345");
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x8");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("usr/lib/liba.so"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_skips_parent_traversal_entries_in_oci_gzip_layer() {
    let dir = TempDir::new("oci-layer-escape");
    write_db(dir.path());
    let layer_hex = layer_digest("feedfacecafe");
    let escape_name = format!("cbom-oci-escape-{}.bin", std::process::id());
    let escape_path = std::env::temp_dir().join(&escape_name);
    let _ = fs::remove_file(&escape_path);

    let malicious_path = format!("../{escape_name}");
    let malicious_payload = aes_payload_at(4);
    let safe_payload = sha256_payload_at(8);
    let layer_tar = build_tar(&[
        (malicious_path.as_str(), malicious_payload.as_slice()),
        ("safe/app.bin", safe_payload.as_slice()),
    ]);
    let gz = gzip_compress(&layer_tar);
    let oci = build_oci_archive(&[(&layer_hex, Some(gz.as_slice()))]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    let escaped_exists = escape_path.exists();
    let _ = fs::remove_file(&escape_path);

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !escaped_exists,
        "layer tar entry escaped the extraction directory: {}",
        escape_path.display()
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("skipping unsafe layer entry"),
        "stderr: {stderr}"
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["layer_id"], "feedfacecafe");
    assert_eq!(findings[0]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[0]["offset"], "0x8");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("safe/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_handles_corrupt_gzip_and_missing_blob_in_oci_archive() {
    let dir = TempDir::new("oci-bad-layers");
    write_db(dir.path());
    let corrupt_hex = layer_digest("111111111111");
    let missing_hex = layer_digest("222222222222");
    let valid_hex = layer_digest("333333333333");
    let corrupt_gzip = [0x1Fu8, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let payload = sha256_payload_at(4);
    let valid_layer = build_tar(&[("opt/app.bin", payload.as_slice())]);
    let oci = build_oci_archive(&[
        (&corrupt_hex, Some(corrupt_gzip.as_slice())),
        (&missing_hex, None),
        (&valid_hex, Some(valid_layer.as_slice())),
    ]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("OCI layer 111111111111"),
        "missing corrupt gzip warning; stderr: {stderr}"
    );
    assert!(
        stderr.contains("OCI layer 222222222222"),
        "missing missing-blob warning; stderr: {stderr}"
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["layer_id"], "333333333333");
    assert_eq!(findings[0]["matched_signature"], "TEST_SHA256_H0");
    assert_eq!(findings[0]["offset"], "0x4");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("opt/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_warns_and_continues_on_bad_oci_index() {
    let dir = TempDir::new("oci-bad-index");
    write_db(dir.path());
    let oci = build_tar(&[
        ("index.json", b"{ not valid json"),
        ("blobs/sha256/placeholder", b"not a blob"),
    ]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("OCI index"), "stderr: {stderr}");
    assert!(parse_findings(&output).is_empty());
}

fn run_scanner_with_timeout(dir: &Path, args: &[&str], timeout: std::time::Duration) -> Output {
    let exe = std::env::var("CARGO_BIN_EXE_binary-signature-engine")
        .unwrap_or_else(|_| "binary-signature-engine".to_string());
    let mut child = Command::new(exe)
        .current_dir(dir)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn binary-signature-engine");
    let start = std::time::Instant::now();
    loop {
        match child
            .try_wait()
            .expect("failed to poll binary-signature-engine")
        {
            Some(_) => {
                return child
                    .wait_with_output()
                    .expect("failed to collect binary-signature-engine output")
            }
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("binary-signature-engine did not finish within {timeout:?}");
            }
            None => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
}

fn build_stripped_elf64(payload: &[u8]) -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
                                                       // e_shoff, e_shnum and e_shstrndx stay zero: no section table or symtab.
    elf.extend_from_slice(payload);
    elf
}

#[test]
fn cli_scans_stripped_elf_without_crashing() {
    let dir = TempDir::new("stripped-elf");
    write_db(dir.path());
    let mut payload = vec![0u8; 8];
    payload.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    payload.extend_from_slice(&[0u8; 8]);
    let elf = build_stripped_elf64(&payload);
    fs::write(dir.path().join("stripped.elf"), &elf).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "stripped.elf", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.to_lowercase().contains("panic"),
        "unexpected panic output: {stderr}"
    );

    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x48");
}

#[test]
fn cli_handles_truncated_and_corrupt_elf_without_panicking() {
    let dir = TempDir::new("corrupt-elf");
    write_db(dir.path());
    let valid_elf = build_stripped_elf64(&[0u8; 16]);
    fs::write(dir.path().join("truncated.elf"), &valid_elf[..20]).unwrap();
    let mut corrupt = vec![0u8; 512];
    corrupt[0..4].copy_from_slice(b"\x7fELF");
    for (i, byte) in corrupt.iter_mut().enumerate().skip(4) {
        *byte = ((i * 37 + 11) % 256) as u8;
    }
    fs::write(dir.path().join("random_elf_magic.bin"), &corrupt).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", ".", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.to_lowercase().contains("panic"),
        "unexpected panic output on stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[cfg(unix)]
#[test]
fn cli_does_not_hang_on_symlink_loop_in_directory() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("symlink-loop");
    write_db(dir.path());
    let tree = dir.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("app.bin"), aes_payload_at(8)).unwrap();
    symlink("..", tree.join("loop")).unwrap();
    symlink(".", tree.join("self")).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "tree", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.to_lowercase().contains("panic"),
        "unexpected panic output: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("tree/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[cfg(unix)]
fn can_test_unreadable_permissions() -> bool {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("perm-probe");
    let path = dir.path().join("probe.bin");
    if fs::write(&path, b"x").is_err() {
        return false;
    }
    if fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).is_err() {
        return false;
    }
    let unreadable = fs::read(&path).is_err();
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
    unreadable
}

#[cfg(unix)]
#[test]
fn cli_warns_on_unreadable_file_and_continues() {
    use std::os::unix::fs::PermissionsExt;

    if !can_test_unreadable_permissions() {
        return;
    }
    let dir = TempDir::new("unreadable-file");
    write_db(dir.path());
    fs::write(dir.path().join("ok.bin"), aes_payload_at(8)).unwrap();
    let denied = dir.path().join("denied.bin");
    fs::write(&denied, aes_payload_at(8)).unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", ".", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    let _ = fs::set_permissions(&denied, fs::Permissions::from_mode(0o644));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("[warn] skipping ") && line.contains("denied.bin")),
        "missing unreadable-file warning; stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("ok.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[cfg(unix)]
#[test]
fn cli_warns_on_walkdir_error_and_continues() {
    use std::os::unix::fs::PermissionsExt;

    if !can_test_unreadable_permissions() {
        return;
    }
    let dir = TempDir::new("walkdir-error");
    write_db(dir.path());
    let tree = dir.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("ok.bin"), aes_payload_at(8)).unwrap();
    let blocked = tree.join("blocked");
    fs::create_dir(&blocked).unwrap();
    fs::write(blocked.join("hidden.bin"), aes_payload_at(8)).unwrap();
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "tree", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("[warn] skipping ") && line.contains("blocked")),
        "missing WalkDir warning; stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("tree/ok.bin"),
        "unexpected file_path: {file_path}"
    );
}

fn append_tar_entry_with_mode<W: Write>(
    builder: &mut Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
) {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_mtime(0);
    let name = path.as_bytes();
    assert!(
        name.len() < header.as_old().name.len(),
        "tar entry name too long: {path}"
    );
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_cksum();
    builder.append(&header, data).unwrap();
}

fn build_tar_with_modes(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for (path, data, mode) in entries {
        append_tar_entry_with_mode(&mut builder, path, data, *mode);
    }
    builder.into_inner().unwrap()
}

#[cfg(unix)]
#[test]
fn cli_warns_on_unreadable_tar_entry_and_continues() {
    if !can_test_unreadable_permissions() {
        return;
    }
    let dir = TempDir::new("tar-unreadable-entry");
    write_db(dir.path());
    let blocked = aes_payload_at(8);
    let safe = aes_payload_at(8);
    let archive = build_tar_with_modes(&[
        ("blocked.bin", blocked.as_slice(), 0o000),
        ("safe/app.bin", safe.as_slice(), 0o644),
    ]);
    fs::write(dir.path().join("plain.tar"), archive).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "plain.tar", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("[warn] skipping ") && line.contains("blocked.bin")),
        "missing tar entry read warning; stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["layer_id"], "tar");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("safe/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[cfg(unix)]
#[test]
fn cli_warns_on_unreadable_oci_layer_entry_and_continues() {
    if !can_test_unreadable_permissions() {
        return;
    }
    let dir = TempDir::new("oci-unreadable-entry");
    write_db(dir.path());
    let layer_hex = layer_digest("444444444444");
    let blocked = aes_payload_at(8);
    let safe = aes_payload_at(8);
    let layer_tar = build_tar_with_modes(&[
        ("blocked.bin", blocked.as_slice(), 0o000),
        ("opt/app.bin", safe.as_slice(), 0o644),
    ]);
    let oci = build_oci_archive(&[(&layer_hex, Some(layer_tar.as_slice()))]);
    fs::write(dir.path().join("image.tar"), oci).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "image.tar", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("[warn] skipping ") && line.contains("blocked.bin")),
        "missing OCI layer entry read warning; stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["layer_id"], "444444444444");
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("opt/app.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_scans_64_mib_file_and_finds_aes_near_end() {
    let dir = TempDir::new("large-file");
    write_db(dir.path());
    let total = 64 * 1024 * 1024u64;
    let offset = total - 4096;
    let path = dir.path().join("large.bin");
    let mut file = fs::File::create(&path).unwrap();
    file.set_len(total).unwrap();
    {
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&hex::decode("637c777bf26b6fc5").unwrap())
            .unwrap();
    }
    drop(file);

    let start = std::time::Instant::now();
    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "large.bin", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(60),
    );
    let elapsed = start.elapsed();

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    let expected_offset = format!("0x{:X}", offset);
    assert_eq!(
        findings[0]["offset"].as_str(),
        Some(expected_offset.as_str())
    );
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "64 MiB scan took too long: {elapsed:?}"
    );
}

#[test]
fn cli_scans_directory_with_2000_small_files() {
    let dir = TempDir::new("many-files");
    write_db(dir.path());
    let many = dir.path().join("many");
    fs::create_dir(&many).unwrap();
    for i in 0..2000 {
        let path = many.join(format!("file_{i:04}.bin"));
        if i == 1234 {
            fs::write(&path, aes_payload_at(4)).unwrap();
        } else {
            fs::write(&path, [0xFFu8; 16]).unwrap();
        }
    }

    let output = run_scanner_with_timeout(
        dir.path(),
        &["--input", "many", "--signatures", "signatures.json"],
        std::time::Duration::from_secs(30),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("many/file_1234.bin"),
        "unexpected file_path: {file_path}"
    );
}

#[test]
fn cli_max_file_size_skips_oversized_file_and_scans_smaller_file() {
    let dir = TempDir::new("max-file-size");
    write_db(dir.path());
    let samples = dir.path().join("samples");
    fs::create_dir(&samples).unwrap();
    fs::write(samples.join("small.bin"), aes_payload_at(8)).unwrap();
    let mut large = vec![0xFFu8; 256];
    large[32..40].copy_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    fs::write(samples.join("large.bin"), &large).unwrap();

    let output = run_scanner_with_timeout(
        dir.path(),
        &[
            "--input",
            "samples",
            "--signatures",
            "signatures.json",
            "--max-file-size",
            "64",
        ],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("[warn] skipping ") && line.contains("large.bin")),
        "missing max-file-size warning; stderr: {stderr}"
    );
    let findings = parse_findings(&output);
    assert_eq!(findings.len(), 1);
    let file_path = normalized(findings[0]["file_path"].as_str().unwrap());
    assert!(
        file_path.ends_with("samples/small.bin"),
        "unexpected file_path: {file_path}"
    );

    let unlimited = run_scanner_with_timeout(
        dir.path(),
        &[
            "--input",
            "samples/large.bin",
            "--signatures",
            "signatures.json",
            "--max-file-size",
            "0",
        ],
        std::time::Duration::from_secs(10),
    );
    assert_eq!(
        unlimited.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&unlimited.stderr)
    );
    let unlimited_findings = parse_findings(&unlimited);
    assert_eq!(unlimited_findings.len(), 1);
    assert_eq!(unlimited_findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(unlimited_findings[0]["offset"], "0x20");
}

fn parse_json_output(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not valid JSON: {}; stdout={:?}; stderr={:?}",
            e,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn cli_format_array_outputs_json_array() {
    let dir = TempDir::new("format-array");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "array",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json_output(&output);
    let findings = parsed.as_array().expect("array format must emit an array");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x10");
}

#[test]
fn cli_format_object_outputs_findings_wrapper_and_nothing_else() {
    let dir = TempDir::new("format-object");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "object",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json_output(&output);
    let object = parsed
        .as_object()
        .expect("object format must emit an object");
    assert_eq!(object.len(), 1, "unexpected top-level keys: {object:?}");
    let findings = object["findings"]
        .as_array()
        .expect("object format must contain a findings array");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x10");
}

#[test]
fn cli_format_object_with_no_matches_outputs_empty_findings_array() {
    let dir = TempDir::new("format-object-empty");
    write_db(dir.path());
    fs::write(dir.path().join("clean.bin"), vec![0xFFu8; 64]).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "clean.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "object",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json_output(&output);
    let object = parsed.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert_eq!(object["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn cli_output_file_with_array_format_writes_json_array() {
    let dir = TempDir::new("format-array-output");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "array",
            "--output",
            "array_findings.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[ok] 1 findings written to array_findings.json"),
        "stderr: {stderr}"
    );
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("array_findings.json")).unwrap())
            .unwrap();
    let findings = written
        .as_array()
        .expect("--output with array format must write an array");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x10");
}

#[test]
fn cli_output_file_with_object_format_writes_findings_wrapper() {
    let dir = TempDir::new("format-object-output");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "object",
            "--output",
            "object_findings.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[ok] 1 findings written to object_findings.json"),
        "stderr: {stderr}"
    );
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("object_findings.json")).unwrap())
            .unwrap();
    let object = written
        .as_object()
        .expect("--output with object format must write an object");
    assert_eq!(object.len(), 1, "unexpected top-level keys: {object:?}");
    let findings = object["findings"]
        .as_array()
        .expect("object output must contain a findings array");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(findings[0]["offset"], "0x10");
}

fn fixture_finding_keys(findings: &[serde_json::Value]) -> Vec<(String, String)> {
    let mut keys: Vec<(String, String)> = findings
        .iter()
        .map(|finding| {
            let matched_signature = finding["matched_signature"]
                .as_str()
                .expect("matched_signature must be a string")
                .to_string();
            let location = match finding.get("layer_id").and_then(|value| value.as_str()) {
                Some(layer_id) => format!("layer:{layer_id}"),
                None => format!(
                    "path:{}",
                    normalized(
                        finding["file_path"]
                            .as_str()
                            .expect("file_path must be a string")
                    )
                ),
            };
            (matched_signature, location)
        })
        .collect();
    keys.sort();
    keys
}

fn checked_in_fixture_expectations(file_name: &str) -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../samples/mock-repo/binary_fixtures")
        .join(file_name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let findings: Vec<serde_json::Value> = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
    fixture_finding_keys(&findings)
}

#[test]
fn cli_scans_checked_in_binary_and_container_fixtures() {
    let scanner_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture_input = "../samples/mock-repo/binary_fixtures";
    let scans = [
        (
            fixture_input.to_string(),
            "expected_findings_binary_fixtures.json",
        ),
        (
            format!("{fixture_input}/weak_image_classic.tar"),
            "expected_findings_weak_image_classic.json",
        ),
        (
            format!("{fixture_input}/weak_image_oci.tar"),
            "expected_findings_weak_image_oci.json",
        ),
    ];

    let mut directory_findings = Vec::new();
    for (index, (input, expected_file)) in scans.iter().enumerate() {
        let output = run_scanner(
            scanner_dir,
            &["--input", input, "--signatures", "signatures.json"],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "scan of {input} failed; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "scan of {input} emitted stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let findings = parse_findings(&output);
        assert_eq!(
            fixture_finding_keys(&findings),
            checked_in_fixture_expectations(expected_file),
            "scan of {input} did not match {expected_file}"
        );
        if index == 0 {
            directory_findings = findings;
        }
    }

    let stripped: Vec<&serde_json::Value> = directory_findings
        .iter()
        .filter(|finding| {
            finding["file_path"]
                .as_str()
                .map(|path| normalized(path).ends_with("stripped_service.elf"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(
        stripped.len(),
        3,
        "stripped ELF must report exactly its three constants: {stripped:?}"
    );
    assert!(
        stripped.iter().all(|finding| {
            finding.get("layer_id").is_none()
                && finding["evidence"]
                    .as_str()
                    .map(|evidence| evidence.starts_with("matched constant bytes "))
                    .unwrap_or(false)
                && !finding["matched_signature"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("OPENSSL_")
        }),
        "stripped ELF must report only constant findings and no symbol findings: {stripped:?}"
    );
}

#[test]
fn cli_cbom_format_uses_default_field_map() {
    let dir = TempDir::new("cbom-default");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 1);
    let finding = findings[0]
        .as_object()
        .expect("each CBOM finding must be an object");
    let mut keys: Vec<&str> = finding.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "algorithm",
            "confidence",
            "evidence",
            "file",
            "host",
            "key_size",
            "library",
            "line",
            "matched_signature",
            "offset",
            "scanner",
            "severity",
            "source"
        ]
    );
    assert_eq!(finding["source"], "binary");
    assert_eq!(finding["file"], "sample.bin");
    assert!(finding["host"].is_null());
    assert!(finding["line"].is_null());
    assert!(finding["library"].is_null());
    assert!(finding["key_size"].is_null());
    assert_eq!(finding["offset"], "0x10");
    assert_eq!(finding["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(finding["algorithm"], "AES");
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(
        finding["evidence"],
        "matched constant bytes 637c777bf26b6fc5"
    );
    assert_eq!(finding["scanner"], "binary-signature-engine");
    assert!(!finding.contains_key("layer_id"));
    assert!(!finding.contains_key("binary_path"));
    assert!(!finding.contains_key("file_path"));
    assert!(!finding.contains_key("source_type"));
}

#[test]
fn cli_cbom_custom_field_map_renames_adds_constants_and_metadata() {
    let dir = TempDir::new("cbom-custom");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();
    fs::write(
        dir.path().join("field-map.json"),
        r#"{
            "file_path": "binary_path",
            "layer_id": "layer",
            "offset": "byte_offset",
            "matched_signature": "signature",
            "algorithm": "algorithm",
            "constants": {"producer": "binary-scanner", "reviewed": false},
            "metadata": {"schema": "cbom-custom", "version": 1},
            "null_if_missing": true
        }"#,
    )
    .unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "field-map.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 3);
    assert_eq!(root["schema"], "cbom-custom");
    assert_eq!(root["version"], 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 1);
    let finding = findings[0]
        .as_object()
        .expect("each CBOM finding must be an object");
    let mut keys: Vec<&str> = finding.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "algorithm",
            "binary_path",
            "byte_offset",
            "confidence",
            "evidence",
            "host",
            "key_size",
            "layer",
            "library",
            "line",
            "producer",
            "reviewed",
            "scanner",
            "severity",
            "signature",
            "source"
        ]
    );
    assert_eq!(finding["binary_path"], "sample.bin");
    assert_eq!(finding["byte_offset"], "0x10");
    assert_eq!(finding["signature"], "TEST_AES_SBOX");
    assert_eq!(finding["algorithm"], "AES");
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(
        finding["evidence"],
        "matched constant bytes 637c777bf26b6fc5"
    );
    assert_eq!(finding["scanner"], "binary-signature-engine");
    assert_eq!(finding["source"], "binary");
    assert!(finding["host"].is_null());
    assert!(finding["line"].is_null());
    assert!(finding["library"].is_null());
    assert!(finding["key_size"].is_null());
    assert_eq!(finding["producer"], "binary-scanner");
    assert_eq!(finding["reviewed"], false);
    assert!(finding["layer"].is_null());
    assert!(!finding.contains_key("file"));
    assert!(!finding.contains_key("offset"));
    assert!(!finding.contains_key("matched_signature"));
    assert!(!finding.contains_key("layer_id"));
}

#[test]
fn cli_cbom_invalid_field_map_exits_one_with_clear_message() {
    let dir = TempDir::new("cbom-invalid-map");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();
    fs::write(
        dir.path().join("bad-map.json"),
        r#"{"file_path": "binary_path", "not_a_scanner_field": "value"}"#,
    )
    .unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "bad-map.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown scanner field 'not_a_scanner_field'"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("valid fields:"), "stderr: {stderr}");
}

#[test]
fn cli_cbom_empty_findings_outputs_empty_findings_array() {
    let dir = TempDir::new("cbom-empty");
    write_db(dir.path());
    fs::write(dir.path().join("clean.bin"), vec![0xFFu8; 64]).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "clean.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn cli_cbom_output_file_writes_mapped_findings() {
    let dir = TempDir::new("cbom-output");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--output",
            "cbom.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[ok] 1 findings written to cbom.json"),
        "stderr: {stderr}"
    );

    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("cbom.json")).unwrap()).unwrap();
    let root = written.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["source"], "binary");
    assert_eq!(findings[0]["file"], "sample.bin");
    assert_eq!(findings[0]["offset"], "0x10");
    assert_eq!(findings[0]["matched_signature"], "TEST_AES_SBOX");
}

fn mixed_payload() -> Vec<u8> {
    let mut payload = vec![0xFFu8; 8];
    payload.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    payload.extend_from_slice(&[0u8; 8]);
    payload.extend_from_slice(&hex::decode("6a09e667").unwrap());
    payload.extend_from_slice(&[0u8; 8]);
    payload.extend_from_slice(&hex::decode("2a864886f70d010101").unwrap());
    payload
}

#[test]
fn cli_cbom_default_contract_maps_fields_nulls_and_severity() {
    let dir = TempDir::new("cbom-contract");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), mixed_payload()).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 3);
    let expected = [
        (
            "TEST_AES_SBOX",
            "AES",
            "info",
            "0x8",
            "matched constant bytes 637c777bf26b6fc5",
        ),
        (
            "TEST_SHA256_H0",
            "SHA-256",
            "high",
            "0x18",
            "matched constant bytes 6a09e667",
        ),
        (
            "TEST_RSA_OID",
            "RSA",
            "medium",
            "0x24",
            "matched constant bytes 2a864886f70d010101",
        ),
    ];
    for (matched_signature, algorithm, severity, offset, evidence) in expected {
        let finding = findings
            .iter()
            .find(|finding| finding["matched_signature"] == matched_signature)
            .unwrap_or_else(|| panic!("missing {matched_signature}: {findings:?}"));
        let object = finding.as_object().expect("finding must be an object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "algorithm",
                "confidence",
                "evidence",
                "file",
                "host",
                "key_size",
                "library",
                "line",
                "matched_signature",
                "offset",
                "scanner",
                "severity",
                "source"
            ],
            "unexpected keys for {matched_signature}"
        );
        assert_eq!(finding["source"], "binary");
        assert_eq!(finding["file"], "sample.bin");
        assert!(finding["host"].is_null());
        assert!(finding["line"].is_null());
        assert!(finding["library"].is_null());
        assert!(finding["key_size"].is_null());
        assert_eq!(finding["algorithm"], algorithm);
        assert_eq!(finding["severity"], severity);
        assert_eq!(finding["offset"], offset);
        assert_eq!(finding["matched_signature"], matched_signature);
        assert_eq!(finding["confidence"], "high");
        assert_eq!(finding["evidence"], evidence);
        assert_eq!(finding["scanner"], "binary-signature-engine");
    }
}

#[test]
fn cli_cbom_default_preserves_layer_id_for_archive_findings() {
    let dir = TempDir::new("cbom-layer");
    write_db(dir.path());
    let inner = build_tar(&[("usr/lib/liba.so", &aes_payload_at(8))]);
    let outer = build_tar(&[("layer_a/layer.tar", inner.as_slice())]);
    fs::write(dir.path().join("layers.tar"), outer).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "layers.tar",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 1);
    let finding = findings[0]
        .as_object()
        .expect("each CBOM finding must be an object");
    let mut keys: Vec<&str> = finding.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "algorithm",
            "confidence",
            "evidence",
            "file",
            "host",
            "key_size",
            "layer_id",
            "library",
            "line",
            "matched_signature",
            "offset",
            "scanner",
            "severity",
            "source"
        ]
    );
    assert_eq!(finding["source"], "binary");
    assert_eq!(finding["file"], "usr/lib/liba.so");
    assert_eq!(finding["layer_id"], "layer_a");
    assert_eq!(finding["algorithm"], "AES");
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["offset"], "0x8");
    assert_eq!(finding["matched_signature"], "TEST_AES_SBOX");
    assert!(finding["host"].is_null());
    assert!(finding["line"].is_null());
    assert!(finding["library"].is_null());
    assert!(finding["key_size"].is_null());
}

#[test]
fn cli_cbom_default_omits_absent_offset_for_symbol_findings() {
    let scanner_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = run_scanner(
        scanner_dir,
        &[
            "--input",
            "../samples/mock-repo/binary_fixtures/weak_service.elf",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed = parse_json_output(&output);
    let findings = parsed["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    let symbol = findings
        .iter()
        .find(|finding| {
            finding["matched_signature"]
                .as_str()
                .map(|signature| signature.starts_with("OPENSSL_"))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("expected a symbol finding: {findings:?}"));
    let object = symbol.as_object().expect("finding must be an object");
    assert!(!object.contains_key("offset"));
    assert!(!object.contains_key("layer_id"));
    assert_eq!(symbol["source"], "binary");
    assert!(symbol["file"]
        .as_str()
        .unwrap_or_default()
        .replace('\\', "/")
        .ends_with("weak_service.elf"));
    assert!(symbol["host"].is_null());
    assert!(symbol["line"].is_null());
    assert!(symbol["library"].is_null());
    assert!(symbol["key_size"].is_null());
    assert!(matches!(
        symbol["severity"].as_str(),
        Some("info" | "medium" | "high")
    ));
    assert!(symbol["evidence"]
        .as_str()
        .unwrap_or_default()
        .starts_with("symbol/import matched: "));
    assert_eq!(symbol["confidence"], "high");
    assert_eq!(symbol["scanner"], "binary-signature-engine");
}

#[test]
fn cli_cbom_value_maps_apply_on_top_of_default() {
    let dir = TempDir::new("cbom-value-map");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), mixed_payload()).unwrap();
    fs::write(
        dir.path().join("field-map.json"),
        r#"{
            "value_maps": {
                "severity": {"warning": "low", "high": "critical"},
                "algorithm": {"AES": "AES-CBC"}
            }
        }"#,
    )
    .unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "field-map.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 1);
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 3);
    let by_signature = |signature: &str| {
        findings
            .iter()
            .find(|finding| finding["matched_signature"] == signature)
            .unwrap_or_else(|| panic!("missing {signature}: {findings:?}"))
    };

    let aes = by_signature("TEST_AES_SBOX");
    assert_eq!(aes["source"], "binary");
    assert_eq!(aes["file"], "sample.bin");
    assert_eq!(aes["algorithm"], "AES-CBC");
    assert_eq!(aes["severity"], "info");
    assert!(aes["host"].is_null());
    assert!(aes["line"].is_null());
    assert!(aes["library"].is_null());
    assert!(aes["key_size"].is_null());

    let sha = by_signature("TEST_SHA256_H0");
    assert_eq!(sha["algorithm"], "SHA-256");
    assert_eq!(sha["severity"], "critical");

    let rsa = by_signature("TEST_RSA_OID");
    assert_eq!(rsa["algorithm"], "RSA");
    assert_eq!(rsa["severity"], "low");
    assert_eq!(rsa["offset"], "0x24");
}

#[test]
fn cli_cbom_default_severity_maps_unrecognized_values_to_unknown() {
    let dir = TempDir::new("cbom-unknown-severity");
    fs::write(
        dir.path().join("signatures.json"),
        r#"{
            "signatures": [
                {"id":"ODD_AES","algorithm":"AES","type":"constant","pattern_hex":"637c777bf26b6fc5","severity":"critical","description":"x"},
                {"id":"ODD_SHA","algorithm":"SHA-256","type":"constant","pattern_hex":"6a09e667","severity":"medium","description":"x"}
            ],
            "symbols": []
        }"#,
    )
    .unwrap();
    let mut payload = vec![0xFFu8; 8];
    payload.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
    payload.extend_from_slice(&[0u8; 8]);
    payload.extend_from_slice(&hex::decode("6a09e667").unwrap());
    fs::write(dir.path().join("sample.bin"), payload).unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let findings = parsed["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 2);
    for finding in findings {
        assert_eq!(finding["severity"], "unknown");
        assert_eq!(finding["source"], "binary");
    }
}

#[test]
fn cli_cbom_field_map_overrides_and_merges_with_default() {
    let dir = TempDir::new("cbom-overlay");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();
    fs::write(
        dir.path().join("field-map.json"),
        r#"{
            "file_path": "binary_path",
            "constants": {"source": "custom-binary", "producer": "scanner-test"},
            "metadata": {"schema": "cbom-override"},
            "null_if_missing": true
        }"#,
    )
    .unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "field-map.json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let parsed = parse_json_output(&output);
    let root = parsed.as_object().expect("CBOM output must be an object");
    assert_eq!(root.len(), 2);
    assert_eq!(root["schema"], "cbom-override");
    let findings = root["findings"]
        .as_array()
        .expect("CBOM output must contain a findings array");
    assert_eq!(findings.len(), 1);
    let finding = findings[0]
        .as_object()
        .expect("each CBOM finding must be an object");
    let mut keys: Vec<&str> = finding.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "algorithm",
            "binary_path",
            "confidence",
            "evidence",
            "host",
            "key_size",
            "layer_id",
            "library",
            "line",
            "matched_signature",
            "offset",
            "producer",
            "scanner",
            "severity",
            "source"
        ]
    );
    assert_eq!(finding["source"], "custom-binary");
    assert_eq!(finding["producer"], "scanner-test");
    assert_eq!(finding["binary_path"], "sample.bin");
    assert!(finding["host"].is_null());
    assert!(finding["line"].is_null());
    assert!(finding["library"].is_null());
    assert!(finding["key_size"].is_null());
    assert!(finding["layer_id"].is_null());
    assert_eq!(finding["algorithm"], "AES");
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["offset"], "0x10");
    assert_eq!(finding["matched_signature"], "TEST_AES_SBOX");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(
        finding["evidence"],
        "matched constant bytes 637c777bf26b6fc5"
    );
    assert_eq!(finding["scanner"], "binary-signature-engine");
    assert!(!finding.contains_key("file"));
}

#[test]
fn cli_cbom_invalid_value_maps_exits_one_with_clear_message() {
    let dir = TempDir::new("cbom-invalid-value-map");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), aes_payload_at(16)).unwrap();
    fs::write(
        dir.path().join("unknown-field-map.json"),
        r#"{"value_maps":{"not_a_scanner_field":{"x":"y"}}}"#,
    )
    .unwrap();

    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "unknown-field-map.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown scanner field 'not_a_scanner_field'"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("value_maps"), "stderr: {stderr}");

    fs::write(
        dir.path().join("bad-shape-map.json"),
        r#"{"value_maps":{"severity":"medium"}}"#,
    )
    .unwrap();
    let output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            "bad-shape-map.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("value_maps for 'severity' must be a JSON object"),
        "stderr: {stderr}"
    );
}

#[test]
fn cli_cbom_example_default_map_matches_built_in_default() {
    let dir = TempDir::new("cbom-default-map-file");
    write_db(dir.path());
    fs::write(dir.path().join("sample.bin"), mixed_payload()).unwrap();

    let default_output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
        ],
    );
    assert_eq!(
        default_output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&default_output.stderr)
    );
    assert!(default_output.stderr.is_empty());

    let map_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/cbom/default-map.json");
    let map_arg = map_path.to_string_lossy().into_owned();
    let mapped_output = run_scanner(
        dir.path(),
        &[
            "--input",
            "sample.bin",
            "--signatures",
            "signatures.json",
            "--format",
            "cbom",
            "--field-map",
            &map_arg,
        ],
    );
    assert_eq!(
        mapped_output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&mapped_output.stderr)
    );
    assert!(mapped_output.stderr.is_empty());

    assert_eq!(
        parse_json_output(&default_output),
        parse_json_output(&mapped_output)
    );
}
