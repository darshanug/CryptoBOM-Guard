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
