use anyhow::{Context, Result};
use clap::Parser;
use flate2::read::GzDecoder;
use goblin::Object;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use tar::Archive;
use walkdir::WalkDir;

const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "binary-signature-engine",
    about = "Scan binaries and container layers for crypto signatures"
)]
struct Args {
    /// File, directory, or .tar (docker save output) to scan
    #[arg(short, long)]
    input: PathBuf,

    /// Signature database JSON
    #[arg(short, long, default_value = "signatures.json")]
    signatures: PathBuf,

    /// Output JSON file (defaults to stdout when omitted)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Maximum file size in bytes to scan (0 = no limit)
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE, value_name = "BYTES")]
    max_file_size: u64,

    /// Output format: array, object, or CBOM export
    #[arg(long, value_enum, default_value = "array")]
    format: OutputFormat,

    /// JSON field mapping file for --format cbom
    #[arg(long, value_name = "FILE")]
    field_map: Option<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
enum OutputFormat {
    Array,
    Object,
    Cbom,
}

// Top-level object wrapper for --format object. Add new optional top-level
// fields here (for example `#[serde(skip_serializing_if = "Option::is_none")]`)
// when the output schema is extended.
#[derive(Debug, Serialize)]
struct ObjectOutput<'a> {
    findings: &'a [Finding],
}

const SCANNER_FIELDS: &[&str] = &[
    "source_type",
    "file_path",
    "layer_id",
    "offset",
    "matched_signature",
    "algorithm",
    "severity",
    "confidence",
    "evidence",
    "scanner",
];

#[derive(Debug)]
struct FieldMap {
    fields: BTreeMap<String, String>,
    constants: Map<String, Value>,
    metadata: Map<String, Value>,
    value_maps: BTreeMap<String, BTreeMap<String, Value>>,
    null_if_missing: bool,
}

fn default_severity_value_map() -> BTreeMap<String, Value> {
    [
        ("info", "info"),
        ("warning", "medium"),
        ("high", "high"),
        ("*", "unknown"),
    ]
    .into_iter()
    .map(|(input, output)| (input.to_string(), Value::String(output.to_string())))
    .collect()
}

// The default CBOM output follows the CBOM engine's common findings contract
// (team/feature/cbom-engine docs/findings-format.md): binary findings always
// include the eight required fields, with constants/nullable fields filled in
// and severity normalized to the contract's allowed values. Keep the mapping
// here so it can change independently of the scanner.
fn default_field_map() -> FieldMap {
    let fields = [
        ("file_path", "file"),
        ("layer_id", "layer_id"),
        ("offset", "offset"),
        ("matched_signature", "matched_signature"),
        ("algorithm", "algorithm"),
        ("severity", "severity"),
        ("confidence", "confidence"),
        ("evidence", "evidence"),
        ("scanner", "scanner"),
    ]
    .into_iter()
    .map(|(scanner_field, output_field)| (scanner_field.to_string(), output_field.to_string()))
    .collect();
    let mut constants = Map::new();
    constants.insert("source".to_string(), Value::String("binary".to_string()));
    constants.insert("host".to_string(), Value::Null);
    constants.insert("line".to_string(), Value::Null);
    constants.insert("library".to_string(), Value::Null);
    constants.insert("key_size".to_string(), Value::Null);
    let mut value_maps = BTreeMap::new();
    value_maps.insert("severity".to_string(), default_severity_value_map());
    FieldMap {
        fields,
        constants,
        metadata: Map::new(),
        value_maps,
        null_if_missing: false,
    }
}

fn load_field_map(path: Option<&Path>) -> Result<FieldMap> {
    let Some(path) = path else {
        return Ok(default_field_map());
    };
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading field map {}", path.display()))?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let document: Value = serde_json::from_str(raw)
        .with_context(|| format!("parsing field map {}", path.display()))?;
    let object = document
        .as_object()
        .with_context(|| format!("field map {} must be a JSON object", path.display()))?;

    // A field-map file is applied on top of the built-in defaults: unspecified
    // settings keep their default values, while listed entries override them.
    let mut map = default_field_map();
    for (key, value) in object {
        match key.as_str() {
            "constants" => {
                let constants = value.as_object().with_context(|| {
                    format!(
                        "field map {}: 'constants' must be a JSON object",
                        path.display()
                    )
                })?;
                for (constant_key, constant_value) in constants {
                    map.constants
                        .insert(constant_key.clone(), constant_value.clone());
                }
            }
            "metadata" => {
                let metadata = value.as_object().with_context(|| {
                    format!(
                        "field map {}: 'metadata' must be a JSON object",
                        path.display()
                    )
                })?;
                for (metadata_key, metadata_value) in metadata {
                    map.metadata
                        .insert(metadata_key.clone(), metadata_value.clone());
                }
            }
            "null_if_missing" => {
                map.null_if_missing = value.as_bool().with_context(|| {
                    format!(
                        "field map {}: 'null_if_missing' must be true or false",
                        path.display()
                    )
                })?;
            }
            "value_maps" => {
                let value_maps = value.as_object().with_context(|| {
                    format!(
                        "field map {}: 'value_maps' must be a JSON object",
                        path.display()
                    )
                })?;
                for (field, rules) in value_maps {
                    if !SCANNER_FIELDS.contains(&field.as_str()) {
                        anyhow::bail!(
                            "unknown scanner field '{}' in field map {} value_maps (valid fields: {})",
                            field,
                            path.display(),
                            SCANNER_FIELDS.join(", ")
                        );
                    }
                    let rules = rules.as_object().with_context(|| {
                        format!(
                            "field map {}: value_maps for '{}' must be a JSON object",
                            path.display(),
                            field
                        )
                    })?;
                    let target = map.value_maps.entry(field.clone()).or_default();
                    for (from, to) in rules {
                        target.insert(from.clone(), to.clone());
                    }
                }
            }
            field => {
                if !SCANNER_FIELDS.contains(&field) {
                    anyhow::bail!(
                        "unknown scanner field '{}' in field map {} (valid fields: {})",
                        field,
                        path.display(),
                        SCANNER_FIELDS.join(", ")
                    );
                }
                let output_field = value.as_str().with_context(|| {
                    format!(
                        "field map {}: mapping for '{}' must be a string output field name",
                        path.display(),
                        field
                    )
                })?;
                if output_field.is_empty() {
                    anyhow::bail!(
                        "field map {}: mapping for '{}' must not be empty",
                        path.display(),
                        field
                    );
                }
                map.fields
                    .insert(field.to_string(), output_field.to_string());
            }
        }
    }
    if map.metadata.contains_key("findings") {
        anyhow::bail!(
            "field map {}: metadata must not define reserved top-level key 'findings'",
            path.display()
        );
    }
    Ok(map)
}

fn map_value(scanner_field: &str, value: &Value, map: &FieldMap) -> Value {
    if let Some(text) = value.as_str() {
        if let Some(rules) = map.value_maps.get(scanner_field) {
            if let Some(mapped) = rules.get(text).or_else(|| rules.get("*")) {
                return mapped.clone();
            }
        }
    }
    value.clone()
}

// Reshape one finding according to the configured field mapping.
fn map_finding(finding: &Finding, map: &FieldMap) -> Result<Value> {
    let source = serde_json::to_value(finding)?;
    let mut output = Map::new();
    for (scanner_field, output_field) in &map.fields {
        match source.get(scanner_field) {
            Some(value) => {
                output.insert(output_field.clone(), map_value(scanner_field, value, map));
            }
            None if map.null_if_missing => {
                output.insert(output_field.clone(), Value::Null);
            }
            None => {}
        }
    }
    for (key, value) in &map.constants {
        output.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(output))
}

fn render_cbom_output(findings: &[Finding], map: &FieldMap) -> Result<String> {
    let mapped = findings
        .iter()
        .map(|finding| map_finding(finding, map))
        .collect::<Result<Vec<_>>>()?;
    let mut output = map.metadata.clone();
    output.insert("findings".to_string(), Value::Array(mapped));
    Ok(serde_json::to_string_pretty(&Value::Object(output))?)
}

fn render_output(
    findings: &[Finding],
    format: OutputFormat,
    field_map: Option<&FieldMap>,
) -> Result<String> {
    match format {
        OutputFormat::Array => Ok(serde_json::to_string_pretty(findings)?),
        OutputFormat::Object => Ok(serde_json::to_string_pretty(&ObjectOutput { findings })?),
        OutputFormat::Cbom => {
            let field_map = field_map.context("missing CBOM field map")?;
            render_cbom_output(findings, field_map)
        }
    }
}

#[derive(Debug, Deserialize)]
struct SignatureDb {
    signatures: Vec<ByteSignature>,
    #[serde(default)]
    symbols: Vec<SymbolSignature>,
    #[serde(skip)]
    compiled: OnceLock<Vec<CompiledSignature>>,
}

#[derive(Debug)]
struct CompiledSignature {
    index: usize,
    pattern: Vec<u8>,
}

impl SignatureDb {
    fn compiled_signatures(&self) -> &[CompiledSignature] {
        self.compiled.get_or_init(|| {
            self.signatures
                .iter()
                .enumerate()
                .filter_map(|(index, sig)| {
                    let pattern = hex::decode(&sig.pattern_hex).ok()?;
                    if pattern.is_empty() {
                        return None;
                    }
                    Some(CompiledSignature { index, pattern })
                })
                .collect()
        })
    }
}

#[derive(Debug, Deserialize, Clone)]
struct ByteSignature {
    id: String,
    algorithm: String,
    // Parsed from the signature database for schema compatibility; not used by matching yet.
    #[allow(dead_code)]
    #[serde(rename = "type")]
    kind: String,
    pattern_hex: String,
    severity: String,
    #[allow(dead_code)]
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize, Clone)]
struct SymbolSignature {
    id: String,
    algorithm: String,
    symbol: String,
    severity: String,
}

#[derive(Debug, Serialize, Clone)]
struct Finding {
    source_type: String,
    file_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    layer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<String>,
    matched_signature: String,
    algorithm: String,
    severity: String,
    confidence: String,
    evidence: String,
    scanner: String,
}

const MAX_OCI_JSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OCI_MANIFEST_DEPTH: usize = 8;
const MAX_OCI_LAYER_DECOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_OCI_LAYER_ENTRIES: usize = 100_000;
const MAX_OCI_TOTAL_ENTRIES: usize = 500_000;

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    digest: String,
}

#[derive(Debug, Deserialize, Default)]
struct OciDocument {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

fn load_db(path: &Path) -> Result<SignatureDb> {
    let raw = fs::read(path).with_context(|| format!("reading signature db {}", path.display()))?;
    let data = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8(raw[3..].to_vec())
            .with_context(|| format!("converting signature db {} to UTF-8", path.display()))?
    } else {
        String::from_utf8(raw)
            .with_context(|| format!("converting signature db {} to UTF-8", path.display()))?
    };
    let db: SignatureDb = serde_json::from_str(&data).context("parsing signature db")?;
    Ok(db)
}

fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn scan_bytes_for_signatures(
    bytes: &[u8],
    file_path: &str,
    layer_id: Option<&str>,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
) {
    for compiled in db.compiled_signatures() {
        let sig = &db.signatures[compiled.index];
        let pattern = compiled.pattern.as_slice();
        for (idx, window) in bytes.windows(pattern.len()).enumerate() {
            if window == pattern {
                out.push(Finding {
                    source_type: if layer_id.is_some() {
                        "container_layer".to_string()
                    } else {
                        "binary".to_string()
                    },
                    file_path: file_path.to_string(),
                    layer_id: layer_id.map(|s| s.to_string()),
                    offset: Some(format!("0x{:X}", idx)),
                    matched_signature: sig.id.clone(),
                    algorithm: sig.algorithm.clone(),
                    severity: sig.severity.clone(),
                    confidence: "high".to_string(),
                    evidence: format!("matched constant bytes {}", sig.pattern_hex),
                    scanner: "binary-signature-engine".to_string(),
                });
                // report first match per signature per file to keep output compact
                break;
            }
        }
    }
}

fn scan_elf_symbols(
    bytes: &[u8],
    file_path: &str,
    layer_id: Option<&str>,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
) {
    let elf = match goblin::elf::Elf::parse(bytes) {
        Ok(e) => e,
        Err(_) => return,
    };

    let mut names: Vec<String> = Vec::new();
    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }

    for sym_sig in &db.symbols {
        if sym_sig.symbol.is_empty() {
            continue;
        }
        if names
            .iter()
            .any(|n| n == &sym_sig.symbol || n.contains(&sym_sig.symbol))
        {
            out.push(Finding {
                source_type: if layer_id.is_some() {
                    "container_layer".to_string()
                } else {
                    "binary".to_string()
                },
                file_path: file_path.to_string(),
                layer_id: layer_id.map(|s| s.to_string()),
                offset: None,
                matched_signature: sym_sig.id.clone(),
                algorithm: sym_sig.algorithm.clone(),
                severity: sym_sig.severity.clone(),
                confidence: "high".to_string(),
                evidence: format!("symbol/import matched: {}", sym_sig.symbol),
                scanner: "binary-signature-engine".to_string(),
            });
        }
    }
}

fn scan_binary_bytes(
    bytes: &[u8],
    file_path: &str,
    layer_id: Option<&str>,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
) {
    // Try to parse as object; even if parsing fails/stripped, still do byte scan.
    match Object::parse(bytes) {
        Ok(Object::Elf(_)) => {
            scan_bytes_for_signatures(bytes, file_path, layer_id, db, out);
            scan_elf_symbols(bytes, file_path, layer_id, db, out);
        }
        Ok(Object::PE(_)) => {
            // Basic PE support: constant scan (symbol extraction can be extended).
            scan_bytes_for_signatures(bytes, file_path, layer_id, db, out);
        }
        Ok(_) => {
            // Other object formats: still do constant scan.
            scan_bytes_for_signatures(bytes, file_path, layer_id, db, out);
        }
        Err(_) => {
            // Not a known object or stripped/odd binary: byte scan only, no crash.
            scan_bytes_for_signatures(bytes, file_path, layer_id, db, out);
        }
    }
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(1024)];
    let non_text = sample
        .iter()
        .filter(|b| {
            let b = **b;
            !(b == 9 || b == 10 || b == 13 || (32..=126).contains(&b))
        })
        .count();
    non_text > sample.len() / 10
}

fn read_file_for_scan(path: &Path, max_file_size: u64) -> Option<Vec<u8>> {
    match fs::metadata(path) {
        Ok(metadata) => {
            if max_file_size > 0 && metadata.len() > max_file_size {
                eprintln!(
                    "[warn] skipping {}: file size {} exceeds --max-file-size limit of {} bytes",
                    path.display(),
                    metadata.len(),
                    max_file_size
                );
                return None;
            }
        }
        Err(err) => {
            eprintln!("[warn] skipping {}: {}", path.display(), err);
            return None;
        }
    }
    match read_file_bytes(path) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            eprintln!("[warn] skipping {}: {}", path.display(), err);
            None
        }
    }
}

#[cfg(test)]
fn scan_regular_file(path: &Path, db: &SignatureDb, out: &mut Vec<Finding>) {
    scan_regular_file_with_limit(path, db, out, DEFAULT_MAX_FILE_SIZE);
}

fn scan_regular_file_with_limit(
    path: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    max_file_size: u64,
) {
    let Some(bytes) = read_file_for_scan(path, max_file_size) else {
        return;
    };
    if !is_probably_binary(&bytes) {
        return;
    }
    scan_binary_bytes(&bytes, &path.display().to_string(), None, db, out);
}

fn walk_regular_files(root: &Path) -> impl Iterator<Item = walkdir::DirEntry> {
    // Symlinks are never followed: archive extraction rejects escaping link
    // targets, and directory scans must not traverse links outside the root.
    let fallback_path = root.to_path_buf();
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(move |entry| match entry {
            Ok(entry) => Some(entry),
            Err(err) => {
                let path = err.path().unwrap_or(fallback_path.as_path());
                eprintln!("[warn] skipping {}: {}", path.display(), err);
                None
            }
        })
        .filter(|entry| entry.file_type().is_file())
}

fn join_archive_path_components<I, S>(components: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    components
        .into_iter()
        .map(|component| component.as_ref().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn archive_entry_file_path(entry_path: &Path, root: &Path) -> String {
    let relative = entry_path.strip_prefix(root).unwrap_or(entry_path);
    join_archive_path_components(
        relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part),
                _ => None,
            }),
    )
}

fn scan_dir(path: &Path, db: &SignatureDb, out: &mut Vec<Finding>, max_file_size: u64) {
    for entry in walk_regular_files(path) {
        scan_regular_file_with_limit(entry.path(), db, out, max_file_size);
    }
}

fn has_windows_drive_prefix(component: &OsStr) -> bool {
    let bytes = component.as_encoded_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Validates an archive entry path or link target and returns a normalized
/// relative path.
///
/// Rejects absolute paths, Windows drive/UNC prefixes, backslash-based paths,
/// parent traversal, NUL bytes, and empty paths. `.` components are harmless
/// and common in legitimate archives, so they are ignored.
fn validate_relative_archive_path(path: &Path) -> Option<PathBuf> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) || raw.contains(&b'\\') {
        return None;
    }
    if path.is_absolute() {
        return None;
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                if has_windows_drive_prefix(part) {
                    return None;
                }
                normalized.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    if normalized.as_os_str().is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn hardlink_target_is_safe_file(canon_root: &Path, relative_target: &Path) -> bool {
    let candidate = canon_root.join(relative_target);
    let metadata = match fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    // Hardlinks may only reference already-extracted regular files, never
    // directories or symlinks.
    if !metadata.file_type().is_file() {
        return false;
    }
    match fs::canonicalize(&candidate) {
        Ok(canonical) => canonical.starts_with(canon_root),
        Err(_) => false,
    }
}

struct SizeLimitedReader<R> {
    inner: R,
    limit: Option<u64>,
    bytes_read: u64,
    exceeded: bool,
}

impl<R: Read> Read for SizeLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(limit) = self.limit else {
            return self.inner.read(buf);
        };
        if self.exceeded {
            return Err(size_limit_error(limit));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = limit.saturating_sub(self.bytes_read);
        let max_read = remaining.saturating_add(1).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        if n == 0 {
            return Ok(0);
        }
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > limit {
            self.exceeded = true;
            return Err(size_limit_error(limit));
        }
        Ok(n)
    }
}

fn size_limit_error(limit: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("decompressed layer exceeds {} byte limit", limit),
    )
}

/// Extracts entries from `reader` into `dest` after validating every entry
/// path and every link target. Unsafe entries are skipped with a warning;
/// malformed metadata is reported as an error.
fn extract_archive_entries<R: Read>(
    reader: R,
    dest: &Path,
    unsafe_warning_prefix: &str,
) -> Result<()> {
    extract_archive_entries_with_limits(reader, dest, unsafe_warning_prefix, None, None).map(|_| ())
}

fn extract_archive_entries_with_limits<R: Read>(
    reader: R,
    dest: &Path,
    unsafe_warning_prefix: &str,
    max_decompressed_bytes: Option<u64>,
    max_entries: Option<usize>,
) -> Result<usize> {
    let canon_root = fs::canonicalize(dest)
        .with_context(|| format!("canonicalizing extraction root {}", dest.display()))?;
    let reader = SizeLimitedReader {
        inner: reader,
        limit: max_decompressed_bytes,
        bytes_read: 0,
        exceeded: false,
    };
    let mut archive = Archive::new(reader);
    let mut entry_count = 0usize;
    for entry in archive.entries().context("reading archive entries")? {
        entry_count += 1;
        if let Some(max) = max_entries.filter(|max| entry_count > *max) {
            anyhow::bail!("entry limit {} exceeded", max);
        }
        let mut entry = entry.context("reading archive entry")?;
        let path = match entry.path() {
            Ok(path) => path.into_owned(),
            Err(err) => {
                eprintln!(
                    "[warn] {}<unreadable entry path>: {}",
                    unsafe_warning_prefix, err
                );
                continue;
            }
        };
        let Some(relative_path) = validate_relative_archive_path(&path) else {
            eprintln!("[warn] {}{}", unsafe_warning_prefix, path.display());
            continue;
        };

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() {
            let link_name = match entry.link_name() {
                Ok(Some(target)) => target.into_owned(),
                Ok(None) => {
                    eprintln!(
                        "[warn] {}{} (symlink without target)",
                        unsafe_warning_prefix,
                        path.display()
                    );
                    continue;
                }
                Err(err) => {
                    eprintln!(
                        "[warn] {}{} (unreadable symlink target: {})",
                        unsafe_warning_prefix,
                        path.display(),
                        err
                    );
                    continue;
                }
            };
            if validate_relative_archive_path(&link_name).is_none() {
                eprintln!(
                    "[warn] {}{} (unsafe symlink target: {})",
                    unsafe_warning_prefix,
                    path.display(),
                    link_name.display()
                );
                continue;
            }
        } else if entry_type.is_hard_link() {
            let link_name = match entry.link_name() {
                Ok(Some(target)) => target.into_owned(),
                Ok(None) => {
                    eprintln!(
                        "[warn] {}{} (hardlink without target)",
                        unsafe_warning_prefix,
                        path.display()
                    );
                    continue;
                }
                Err(err) => {
                    eprintln!(
                        "[warn] {}{} (unreadable hardlink target: {})",
                        unsafe_warning_prefix,
                        path.display(),
                        err
                    );
                    continue;
                }
            };
            let Some(relative_target) = validate_relative_archive_path(&link_name) else {
                eprintln!(
                    "[warn] {}{} (unsafe hardlink target: {})",
                    unsafe_warning_prefix,
                    path.display(),
                    link_name.display()
                );
                continue;
            };
            if !hardlink_target_is_safe_file(&canon_root, &relative_target) {
                eprintln!(
                    "[warn] {}{} (hardlink target is missing or not a regular file inside the extraction root: {})",
                    unsafe_warning_prefix,
                    path.display(),
                    link_name.display()
                );
                continue;
            }
        }

        match entry.unpack_in(dest) {
            Ok(true) => {}
            Ok(false) => eprintln!("[warn] {}{}", unsafe_warning_prefix, path.display()),
            Err(err) => eprintln!(
                "[warn] unpack {}: {}",
                dest.join(&relative_path).display(),
                err
            ),
        }
    }
    Ok(entry_count)
}

fn with_extraction_workspace_in<T>(
    base: &Path,
    scan: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let workspace = tempfile::Builder::new()
        .prefix("cbom-scan-")
        .tempdir_in(base)
        .with_context(|| {
            format!(
                "creating temporary extraction workspace in {}",
                base.display()
            )
        })?;
    scan(workspace.path())
}

fn with_extraction_workspace<T>(scan: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    with_extraction_workspace_in(&std::env::temp_dir(), scan)
}

fn scan_tar_layers(
    tar_path: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    max_file_size: u64,
) -> Result<()> {
    // The workspace is removed automatically on both success and failure.
    with_extraction_workspace(|temp_dir| {
        scan_tar_layers_in(tar_path, temp_dir, db, out, max_file_size)
    })
}

fn scan_tar_layers_in(
    tar_path: &Path,
    temp_dir: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    max_file_size: u64,
) -> Result<()> {
    // First pass: extract the outer archive with strict entry/link validation.
    let outer = File::open(tar_path).with_context(|| format!("open tar {}", tar_path.display()))?;
    extract_archive_entries(outer, temp_dir, "skipping unsafe tar entry: ")?;

    // Docker 29-style OCI image layout: index.json + blobs/sha256/.
    let index_path = temp_dir.join("index.json");
    let blobs_dir = temp_dir.join("blobs").join("sha256");
    if index_path.is_file() && blobs_dir.is_dir() {
        scan_oci_layout(temp_dir, &index_path, &blobs_dir, db, out, max_file_size);
        return Ok(());
    }

    // Find layer tar files
    let mut layer_tars: Vec<PathBuf> = Vec::new();
    for entry in walk_regular_files(temp_dir) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "layer.tar"
            || (name.ends_with(".tar") && entry.path().to_string_lossy().contains("layer"))
        {
            layer_tars.push(entry.path().to_path_buf());
        }
    }

    // If no layer tars found, maybe the input tar itself is a plain tar of files - scan it directly.
    if layer_tars.is_empty() {
        for entry in walk_regular_files(temp_dir) {
            let Some(bytes) = read_file_for_scan(entry.path(), max_file_size) else {
                continue;
            };
            if !is_probably_binary(&bytes) {
                continue;
            }
            let rel = archive_entry_file_path(entry.path(), temp_dir);
            scan_binary_bytes(&bytes, &rel, Some("tar"), db, out);
        }
        return Ok(());
    }

    for layer_tar in layer_tars {
        let layer_id = layer_tar
            .parent()
            .filter(|parent| *parent != temp_dir)
            .and_then(|parent| parent.file_name())
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown-layer".to_string());
        let layer_workspace = tempfile::Builder::new()
            .prefix("layer-")
            .tempdir_in(temp_dir)
            .with_context(|| format!("creating extraction workspace for layer {}", layer_id))?;
        let layer_dir = layer_workspace.path();
        let lf = match File::open(&layer_tar) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[warn] layer {}: {}", layer_id, e);
                continue;
            }
        };
        let unsafe_warning_prefix = format!("skipping unsafe layer entry {}:", layer_id);
        extract_archive_entries(lf, layer_dir, &unsafe_warning_prefix)
            .with_context(|| format!("extracting layer {}", layer_id))?;
        for entry in walk_regular_files(layer_dir) {
            let Some(bytes) = read_file_for_scan(entry.path(), max_file_size) else {
                continue;
            };
            if !is_probably_binary(&bytes) {
                continue;
            }
            let rel = archive_entry_file_path(entry.path(), layer_dir);
            scan_binary_bytes(&bytes, &rel, Some(&layer_id), db, out);
        }
    }

    Ok(())
}

fn sha256_digest_hex(digest: &str) -> Option<&str> {
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex)
    } else {
        None
    }
}

enum OciLayerReader {
    Plain(File),
    Gzip(GzDecoder<File>),
}

impl Read for OciLayerReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            OciLayerReader::Plain(file) => file.read(buf),
            OciLayerReader::Gzip(decoder) => decoder.read(buf),
        }
    }
}

fn scan_oci_layout(
    temp_dir: &Path,
    index_path: &Path,
    blobs_dir: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    max_file_size: u64,
) {
    let raw = match fs::read(index_path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("[warn] OCI index {}: {}", index_path.display(), err);
            return;
        }
    };
    if raw.len() as u64 > MAX_OCI_JSON_BYTES {
        eprintln!(
            "[warn] OCI index {}: size exceeds {} byte limit; skipping",
            index_path.display(),
            MAX_OCI_JSON_BYTES
        );
        return;
    }
    let index: OciDocument = match serde_json::from_slice(&raw) {
        Ok(index) => index,
        Err(err) => {
            eprintln!("[warn] OCI index {}: {}", index_path.display(), err);
            return;
        }
    };
    if index.manifests.is_empty() {
        eprintln!(
            "[warn] OCI index {}: no manifests found",
            index_path.display()
        );
        return;
    }

    let mut visited = HashSet::new();
    let mut total_entries = 0usize;
    follow_oci_descriptors(
        &index.manifests,
        0,
        blobs_dir,
        temp_dir,
        db,
        out,
        &mut visited,
        &mut total_entries,
        max_file_size,
    );
}

#[allow(clippy::too_many_arguments)]
fn follow_oci_descriptors(
    descriptors: &[OciDescriptor],
    depth: usize,
    blobs_dir: &Path,
    temp_dir: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    visited: &mut HashSet<String>,
    total_entries: &mut usize,
    max_file_size: u64,
) {
    if depth > MAX_OCI_MANIFEST_DEPTH {
        eprintln!(
            "[warn] OCI manifest nesting exceeds {} levels; skipping",
            MAX_OCI_MANIFEST_DEPTH
        );
        return;
    }
    for descriptor in descriptors {
        let Some(hex) = sha256_digest_hex(&descriptor.digest) else {
            eprintln!(
                "[warn] OCI descriptor has unsupported digest: {}",
                descriptor.digest
            );
            continue;
        };
        if !visited.insert(hex.to_string()) {
            continue;
        }
        let blob_path = blobs_dir.join(hex);
        let metadata = match fs::metadata(&blob_path) {
            Ok(metadata) => metadata,
            Err(err) => {
                eprintln!("[warn] OCI manifest sha256:{}: {}", hex, err);
                continue;
            }
        };
        if !metadata.is_file() {
            eprintln!(
                "[warn] OCI manifest sha256:{}: blob is not a regular file",
                hex
            );
            continue;
        }
        if metadata.len() > MAX_OCI_JSON_BYTES {
            eprintln!(
                "[warn] OCI manifest sha256:{}: size exceeds {} byte limit; skipping",
                hex, MAX_OCI_JSON_BYTES
            );
            continue;
        }
        let raw = match fs::read(&blob_path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("[warn] OCI manifest sha256:{}: {}", hex, err);
                continue;
            }
        };
        let document: OciDocument = match serde_json::from_slice(&raw) {
            Ok(document) => document,
            Err(err) => {
                eprintln!("[warn] OCI manifest sha256:{}: {}", hex, err);
                continue;
            }
        };

        if !document.manifests.is_empty() {
            follow_oci_descriptors(
                &document.manifests,
                depth + 1,
                blobs_dir,
                temp_dir,
                db,
                out,
                visited,
                total_entries,
                max_file_size,
            );
        }
        for layer in &document.layers {
            let Some(layer_hex) = sha256_digest_hex(&layer.digest) else {
                eprintln!("[warn] OCI layer has unsupported digest: {}", layer.digest);
                continue;
            };
            if !visited.insert(layer_hex.to_string()) {
                continue;
            }
            scan_oci_layer_blob(
                layer_hex,
                blobs_dir,
                temp_dir,
                db,
                out,
                total_entries,
                max_file_size,
            );
        }
    }
}

fn scan_oci_layer_blob(
    digest_hex: &str,
    blobs_dir: &Path,
    temp_dir: &Path,
    db: &SignatureDb,
    out: &mut Vec<Finding>,
    total_entries: &mut usize,
    max_file_size: u64,
) {
    let layer_id = digest_hex.get(..12).unwrap_or(digest_hex);
    if *total_entries >= MAX_OCI_TOTAL_ENTRIES {
        eprintln!(
            "[warn] OCI layer {}: total entry limit {} reached; skipping layer",
            layer_id, MAX_OCI_TOTAL_ENTRIES
        );
        return;
    }

    let blob_path = blobs_dir.join(digest_hex);
    let metadata = match fs::metadata(&blob_path) {
        Ok(metadata) => metadata,
        Err(err) => {
            eprintln!("[warn] OCI layer {}: {}", layer_id, err);
            return;
        }
    };
    if !metadata.is_file() {
        eprintln!("[warn] OCI layer {}: blob is not a regular file", layer_id);
        return;
    }
    let mut file = match File::open(&blob_path) {
        Ok(file) => file,
        Err(err) => {
            eprintln!("[warn] OCI layer {}: {}", layer_id, err);
            return;
        }
    };
    let mut magic = [0u8; 2];
    let magic_len = match file.read(&mut magic) {
        Ok(n) => n,
        Err(err) => {
            eprintln!("[warn] OCI layer {}: {}", layer_id, err);
            return;
        }
    };
    if let Err(err) = file.seek(SeekFrom::Start(0)) {
        eprintln!("[warn] OCI layer {}: {}", layer_id, err);
        return;
    }
    let reader = if magic_len == 2 && magic == [0x1F, 0x8B] {
        OciLayerReader::Gzip(GzDecoder::new(file))
    } else {
        OciLayerReader::Plain(file)
    };

    let layer_workspace = match tempfile::Builder::new()
        .prefix("oci-layer-")
        .tempdir_in(temp_dir)
    {
        Ok(workspace) => workspace,
        Err(err) => {
            eprintln!("[warn] OCI layer {}: {}", layer_id, err);
            return;
        }
    };
    let layer_dir = layer_workspace.path();
    let unsafe_warning_prefix = format!("skipping unsafe layer entry {}: ", layer_id);
    let remaining_entries = MAX_OCI_TOTAL_ENTRIES - *total_entries;
    let max_entries = MAX_OCI_LAYER_ENTRIES.min(remaining_entries);
    match extract_archive_entries_with_limits(
        reader,
        layer_dir,
        &unsafe_warning_prefix,
        Some(MAX_OCI_LAYER_DECOMPRESSED_BYTES),
        Some(max_entries),
    ) {
        Ok(entries) => *total_entries += entries,
        Err(err) => {
            eprintln!("[warn] OCI layer {}: {:#}", layer_id, err);
            return;
        }
    }

    for entry in walk_regular_files(layer_dir) {
        let Some(bytes) = read_file_for_scan(entry.path(), max_file_size) else {
            continue;
        };
        if !is_probably_binary(&bytes) {
            continue;
        }
        let rel = archive_entry_file_path(entry.path(), layer_dir);
        scan_binary_bytes(&bytes, &rel, Some(layer_id), db, out);
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let field_map = match args.format {
        OutputFormat::Cbom => Some(load_field_map(args.field_map.as_deref())?),
        _ if args.field_map.is_some() => {
            anyhow::bail!("--field-map can only be used with --format cbom")
        }
        _ => None,
    };
    let db = load_db(&args.signatures)?;
    let mut findings: Vec<Finding> = Vec::new();

    let input = &args.input;
    if !input.exists() {
        anyhow::bail!("input not found: {}", input.display());
    }

    if input.is_file() {
        let name = input
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        if name.ends_with(".tar") {
            scan_tar_layers(input, &db, &mut findings, args.max_file_size)?;
        } else {
            scan_regular_file_with_limit(input, &db, &mut findings, args.max_file_size);
        }
    } else if input.is_dir() {
        scan_dir(input, &db, &mut findings, args.max_file_size);
    }

    let json = render_output(&findings, args.format, field_map.as_ref())?;
    if let Some(out_path) = args.output {
        fs::write(&out_path, &json).with_context(|| format!("write {}", out_path.display()))?;
        eprintln!(
            "[ok] {} findings written to {}",
            findings.len(),
            out_path.display()
        );
    } else {
        println!("{}", json);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> SignatureDb {
        serde_json::from_str(r#"{
            "signatures": [
                {"id":"AES_SBOX","algorithm":"AES","type":"constant","pattern_hex":"637c777bf26b6fc5","severity":"info","description":"aes sbox"},
                {"id":"SHA1_H0","algorithm":"SHA-1","type":"constant","pattern_hex":"67452301","severity":"high","description":"sha1"}
            ],
            "symbols": [
                {"id":"MD5_INIT","algorithm":"MD5","symbol":"MD5_Init","severity":"high"}
            ]
        }"#).unwrap()
    }

    #[test]
    fn detects_aes_sbox_constant() {
        let db = test_db();
        let mut bytes = vec![0u8; 64];
        bytes.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
        bytes.extend_from_slice(&[0u8; 32]);
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "test.bin", None, &db, &mut out);
        assert!(out.iter().any(|f| f.algorithm == "AES"));
    }

    #[test]
    fn detects_sha1_constant() {
        let db = test_db();
        let mut bytes = vec![0u8; 16];
        bytes.extend_from_slice(&hex::decode("67452301").unwrap());
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "test.bin", None, &db, &mut out);
        assert!(out.iter().any(|f| f.algorithm == "SHA-1"));
    }

    #[test]
    fn no_false_match_on_clean_bytes() {
        let db = test_db();
        let bytes = vec![0u8; 128];
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "clean.bin", None, &db, &mut out);
        assert!(out.is_empty());
    }

    use std::sync::atomic::{AtomicU32, Ordering};

    fn db_from_json(json: &str) -> SignatureDb {
        serde_json::from_str(json).unwrap()
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "cbom-scanner-unit-{}-{}-{}",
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

    struct SectionSpec {
        name: u32,
        kind: u32,
        offset: u64,
        size: u64,
        link: u32,
        info: u32,
        align: u64,
        entsize: u64,
    }

    fn elf_section_header(spec: SectionSpec) -> [u8; 64] {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&spec.name.to_le_bytes());
        sh[4..8].copy_from_slice(&spec.kind.to_le_bytes());
        sh[24..32].copy_from_slice(&spec.offset.to_le_bytes());
        sh[32..40].copy_from_slice(&spec.size.to_le_bytes());
        sh[40..44].copy_from_slice(&spec.link.to_le_bytes());
        sh[44..48].copy_from_slice(&spec.info.to_le_bytes());
        sh[48..56].copy_from_slice(&spec.align.to_le_bytes());
        sh[56..64].copy_from_slice(&spec.entsize.to_le_bytes());
        sh
    }

    /// Builds a minimal little-endian ELF64 file with a `.symtab` containing one function symbol.
    fn build_elf64_with_symbol(symbol: &str) -> Vec<u8> {
        fn align8(n: usize) -> usize {
            (n + 7) & !7
        }

        let mut strtab = vec![0u8];
        strtab.extend_from_slice(symbol.as_bytes());
        strtab.push(0);
        let shstrtab = b"\0.strtab\0.symtab\0.shstrtab\0".to_vec();

        let strtab_off = 64usize;
        let shstrtab_off = strtab_off + strtab.len();
        let symtab_off = align8(shstrtab_off + shstrtab.len());

        let mut symtab = vec![0u8; 24]; // STN_UNDEF
        symtab.extend_from_slice(&1u32.to_le_bytes()); // st_name -> strtab[1]
        symtab.push(0x12); // STB_GLOBAL | STT_FUNC
        symtab.push(0); // st_other
        symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx
        symtab.extend_from_slice(&0u64.to_le_bytes()); // st_value
        symtab.extend_from_slice(&(symbol.len() as u64).to_le_bytes()); // st_size

        let shoff = align8(symtab_off + symtab.len());
        let mut elf = vec![0u8; shoff + 4 * 64];

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

        elf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
        elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);
        elf[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);

        let sections = [
            [0u8; 64],
            elf_section_header(SectionSpec {
                name: 1,
                kind: 3,
                offset: strtab_off as u64,
                size: strtab.len() as u64,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            }),
            elf_section_header(SectionSpec {
                name: 9,
                kind: 2,
                offset: symtab_off as u64,
                size: symtab.len() as u64,
                link: 1,
                info: 1,
                align: 8,
                entsize: 24,
            }),
            elf_section_header(SectionSpec {
                name: 17,
                kind: 3,
                offset: shstrtab_off as u64,
                size: shstrtab.len() as u64,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            }),
        ];
        for (i, sh) in sections.iter().enumerate() {
            let start = shoff + i * 64;
            elf[start..start + 64].copy_from_slice(sh);
        }
        elf
    }

    #[test]
    fn detects_multiple_signatures_in_one_buffer() {
        let db = test_db();
        let mut bytes = vec![0xAAu8; 16];
        bytes.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap()); // 0x10
        bytes.extend_from_slice(&[0xBBu8; 12]);
        bytes.extend_from_slice(&hex::decode("67452301").unwrap()); // 0x24
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "multi.bin", None, &db, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].matched_signature, "AES_SBOX");
        assert_eq!(out[0].algorithm, "AES");
        assert_eq!(out[0].severity, "info");
        assert_eq!(out[0].offset.as_deref(), Some("0x10"));
        assert_eq!(out[0].file_path, "multi.bin");
        assert_eq!(out[0].source_type, "binary");
        assert!(out[0].layer_id.is_none());
        assert_eq!(out[0].confidence, "high");
        assert_eq!(out[0].evidence, "matched constant bytes 637c777bf26b6fc5");
        assert_eq!(out[0].scanner, "binary-signature-engine");
        assert_eq!(out[1].matched_signature, "SHA1_H0");
        assert_eq!(out[1].algorithm, "SHA-1");
        assert_eq!(out[1].severity, "high");
        assert_eq!(out[1].offset.as_deref(), Some("0x24"));
    }

    #[test]
    fn reports_only_first_occurrence_per_signature() {
        let db = test_db();
        let pattern = hex::decode("637c777bf26b6fc5").unwrap();
        let mut bytes = vec![0u8; 4];
        bytes.extend_from_slice(&pattern); // 0x4
        bytes.extend_from_slice(&[0u8; 20]);
        bytes.extend_from_slice(&pattern); // 0x20
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "repeat.bin", None, &db, &mut out);
        let matches: Vec<_> = out
            .iter()
            .filter(|f| f.matched_signature == "AES_SBOX")
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].offset.as_deref(), Some("0x4"));
    }

    #[test]
    fn matches_patterns_at_exact_buffer_boundaries() {
        let db = test_db();
        let pattern = hex::decode("67452301").unwrap();

        let mut at_start = pattern.clone();
        at_start.extend_from_slice(&[0u8; 8]);
        let mut at_end = vec![0u8; 8];
        at_end.extend_from_slice(&pattern);
        let exact = pattern.clone();

        let cases = [
            ("start.bin", at_start, "0x0"),
            ("end.bin", at_end, "0x8"),
            ("exact.bin", exact, "0x0"),
        ];
        for (name, bytes, expected_offset) in cases {
            let mut out = Vec::new();
            scan_bytes_for_signatures(&bytes, name, None, &db, &mut out);
            assert_eq!(out.len(), 1, "expected exactly one finding for {name}");
            assert_eq!(out[0].matched_signature, "SHA1_H0");
            assert_eq!(out[0].offset.as_deref(), Some(expected_offset));
        }

        // One byte shorter than the pattern must not match or panic.
        let mut out = Vec::new();
        scan_bytes_for_signatures(
            &pattern[..pattern.len() - 1],
            "short.bin",
            None,
            &db,
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn empty_input_and_empty_pattern_produce_no_findings() {
        let db = test_db();
        let mut out = Vec::new();
        scan_bytes_for_signatures(&[], "empty.bin", None, &db, &mut out);
        assert!(out.is_empty());

        let db_with_empty_pattern = db_from_json(
            r#"{
                "signatures": [
                    {"id":"EMPTY_PATTERN","algorithm":"AES","type":"constant","pattern_hex":"","severity":"info"},
                    {"id":"SHA256_H0","algorithm":"SHA-256","type":"constant","pattern_hex":"6a09e667","severity":"info"}
                ]
            }"#,
        );
        let mut out = Vec::new();
        scan_bytes_for_signatures(
            &[0xAB; 32],
            "bytes.bin",
            None,
            &db_with_empty_pattern,
            &mut out,
        );
        assert!(out.is_empty(), "empty pattern must never panic or match");

        let mut out = Vec::new();
        scan_bytes_for_signatures(
            &hex::decode("6a09e667").unwrap(),
            "sha256.bin",
            None,
            &db_with_empty_pattern,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].matched_signature, "SHA256_H0");
    }

    #[test]
    fn malformed_hex_patterns_are_skipped_without_affecting_valid_signatures() {
        let db = db_from_json(
            r#"{
                "signatures": [
                    {"id":"ODD_HEX","algorithm":"AES","type":"constant","pattern_hex":"abc","severity":"high"},
                    {"id":"NON_HEX","algorithm":"AES","type":"constant","pattern_hex":"zzzz","severity":"high"},
                    {"id":"VALID","algorithm":"SHA-256","type":"constant","pattern_hex":"6A09E667","severity":"info"}
                ]
            }"#,
        );
        let mut bytes = vec![0xFFu8; 8];
        bytes.extend_from_slice(&hex::decode("6a09e667").unwrap());
        let mut out = Vec::new();
        scan_bytes_for_signatures(&bytes, "mixed.bin", None, &db, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].matched_signature, "VALID");
        assert_eq!(out[0].offset.as_deref(), Some("0x8"));
    }

    #[test]
    fn arbitrary_bytes_are_scanned_without_panicking() {
        let db = test_db();
        let mut bytes: Vec<u8> = (0u8..=255).collect();
        bytes.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
        let mut out = Vec::new();
        scan_binary_bytes(&bytes, "random.bin", None, &db, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].matched_signature, "AES_SBOX");
        assert_eq!(out[0].offset.as_deref(), Some("0x100"));
    }

    #[test]
    fn is_probably_binary_classifies_empty_text_and_binary_samples() {
        assert!(!is_probably_binary(&[]));
        assert!(!is_probably_binary(
            b"plain ASCII text\nwith tabs\tand CRLF\r\n"
        ));
        assert!(is_probably_binary(&[
            0u8, 1, 2, 3, 255, 254, 253, 252, 251, 250
        ]));

        // Only the first 1024 bytes are sampled: a text prefix hides binary data after it.
        let mut sampled = vec![b'a'; 1024];
        sampled.extend_from_slice(&[0u8; 64]);
        assert!(!is_probably_binary(&sampled));
    }

    #[test]
    fn load_db_reads_signatures_and_defaults_optional_symbols() {
        let dir = TempDir::new("load-db");
        let path = dir.path().join("signatures.json");
        fs::write(
            &path,
            r#"{
                "signatures": [
                    {"id":"AES_SBOX","algorithm":"AES","type":"constant","pattern_hex":"637c777bf26b6fc5","severity":"info"}
                ]
            }"#,
        )
        .unwrap();
        let db = load_db(&path).unwrap();
        assert_eq!(db.signatures.len(), 1);
        assert_eq!(db.signatures[0].id, "AES_SBOX");
        assert_eq!(db.signatures[0].kind, "constant");
        assert_eq!(db.signatures[0].description, "");
        assert!(db.symbols.is_empty());
    }

    #[test]
    fn load_db_reports_missing_and_invalid_files() {
        let dir = TempDir::new("bad-db");

        let missing = dir.path().join("missing.json");
        let err = load_db(&missing).unwrap_err().to_string();
        assert!(
            err.contains("reading signature db"),
            "unexpected error: {err}"
        );

        let invalid_json = dir.path().join("invalid.json");
        fs::write(&invalid_json, "{ not valid json").unwrap();
        let err = load_db(&invalid_json).unwrap_err().to_string();
        assert!(
            err.contains("parsing signature db"),
            "unexpected error: {err}"
        );

        let missing_field = dir.path().join("missing-field.json");
        fs::write(
            &missing_field,
            r#"{"signatures":[{"id":"X","algorithm":"AES","type":"constant","severity":"info"}]}"#,
        )
        .unwrap();
        let err = load_db(&missing_field).unwrap_err().to_string();
        assert!(
            err.contains("parsing signature db"),
            "unexpected error: {err}"
        );

        let missing_signatures = dir.path().join("missing-signatures.json");
        fs::write(&missing_signatures, r#"{"symbols":[]}"#).unwrap();
        let err = load_db(&missing_signatures).unwrap_err().to_string();
        assert!(
            err.contains("parsing signature db"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn read_file_bytes_roundtrips_arbitrary_bytes_and_reports_missing_file() {
        let dir = TempDir::new("read-bytes");
        let path = dir.path().join("all-bytes.bin");
        let data: Vec<u8> = (0u8..=255).collect();
        fs::write(&path, &data).unwrap();
        assert_eq!(read_file_bytes(&path).unwrap(), data);

        let missing = dir.path().join("missing.bin");
        let err = read_file_bytes(&missing).unwrap_err().to_string();
        assert!(err.contains("open"), "unexpected error: {err}");
    }

    #[test]
    fn scan_regular_file_skips_text_empty_and_missing_files() {
        let db = test_db();
        let dir = TempDir::new("regular-file");
        let mut out = Vec::new();

        // Missing file: warns and skips without adding findings or panicking.
        scan_regular_file(&dir.path().join("missing.bin"), &db, &mut out);
        assert!(out.is_empty());

        // Empty file: not considered binary.
        let empty = dir.path().join("empty.bin");
        fs::write(&empty, b"").unwrap();
        scan_regular_file(&empty, &db, &mut out);
        assert!(out.is_empty());

        // Text file that embeds the raw pattern bytes is still treated as text and skipped.
        let mut text = vec![b'A'; 128];
        text.extend_from_slice(&hex::decode("637c777bf26b6fc5").unwrap());
        text.extend_from_slice(&[b'B'; 256]);
        let text_path = dir.path().join("notes.txt");
        fs::write(&text_path, &text).unwrap();
        scan_regular_file(&text_path, &db, &mut out);
        assert!(out.is_empty());

        // Binary file containing a known constant is reported.
        let mut binary = vec![0xFFu8; 4];
        binary.extend_from_slice(&hex::decode("67452301").unwrap());
        let binary_path = dir.path().join("sample.bin");
        fs::write(&binary_path, &binary).unwrap();
        scan_regular_file(&binary_path, &db, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].matched_signature, "SHA1_H0");
        assert_eq!(out[0].offset.as_deref(), Some("0x4"));
        assert!(out[0].file_path.ends_with("sample.bin"));
    }

    #[test]
    fn detects_elf_symbol_signature_and_reports_symbol_evidence() {
        let db = test_db();
        let elf = build_elf64_with_symbol("MD5_Init");
        let mut out = Vec::new();
        scan_binary_bytes(&elf, "libsample.so", None, &db, &mut out);
        let finding = out
            .iter()
            .find(|f| f.matched_signature == "MD5_INIT")
            .expect("expected ELF symbol finding");
        assert_eq!(finding.algorithm, "MD5");
        assert_eq!(finding.severity, "high");
        assert_eq!(finding.source_type, "binary");
        assert!(finding.offset.is_none());
        assert_eq!(finding.confidence, "high");
        assert_eq!(finding.evidence, "symbol/import matched: MD5_Init");
    }

    #[test]
    fn elf_symbol_matching_supports_substrings_and_ignores_empty_symbols() {
        let db = db_from_json(
            r#"{
                "signatures": [],
                "symbols": [
                    {"id":"MD5_WRAPPER","algorithm":"MD5","symbol":"MD5_Init","severity":"high"},
                    {"id":"EMPTY_SYMBOL","algorithm":"AES","symbol":"","severity":"high"}
                ]
            }"#,
        );
        let elf = build_elf64_with_symbol("vendor_MD5_Init_wrapper");
        let mut out = Vec::new();
        scan_binary_bytes(&elf, "libvendor.so", Some("layer-1"), &db, &mut out);
        assert_eq!(out.len(), 1, "unexpected findings: {out:?}");
        assert_eq!(out[0].matched_signature, "MD5_WRAPPER");
        assert_eq!(out[0].source_type, "container_layer");
        assert_eq!(out[0].layer_id.as_deref(), Some("layer-1"));
        assert!(out[0].offset.is_none());
    }

    #[test]
    fn non_elf_binary_input_yields_no_symbol_findings() {
        let db = db_from_json(
            r#"{
                "signatures": [],
                "symbols": [{"id":"MD5_INIT","algorithm":"MD5","symbol":"MD5_Init","severity":"high"}]
            }"#,
        );
        let mut out = Vec::new();
        scan_binary_bytes(
            b"\x00\x01not an elf MD5_Init\xff",
            "not-elf.bin",
            None,
            &db,
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn sha256_digest_hex_accepts_only_sha256_hex_digests() {
        let hex = "0123456789abcdef".repeat(4);
        let digest = format!("sha256:{hex}");
        assert_eq!(sha256_digest_hex(&digest), Some(hex.as_str()));
        assert_eq!(sha256_digest_hex(&format!("sha512:{hex}")), None);
        assert_eq!(sha256_digest_hex("sha256:abc"), None);
        assert_eq!(
            sha256_digest_hex(&format!("sha256:{}", "g".repeat(64))),
            None
        );
    }

    #[test]
    fn size_limited_reader_rejects_oversized_input() {
        let mut reader = SizeLimitedReader {
            inner: std::io::Cursor::new(vec![0u8; 32]),
            limit: Some(16),
            bytes_read: 0,
            exceeded: false,
        };
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).unwrap_err();
        assert!(
            err.to_string()
                .contains("decompressed layer exceeds 16 byte limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn extract_archive_entries_enforces_entry_limit() {
        let dir = TempDir::new("entry-limit");
        let mut builder = tar::Builder::new(Vec::new());
        for name in ["a.bin", "b.bin"] {
            let data = b"x";
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, &data[..]).unwrap();
        }
        let tar_bytes = builder.into_inner().unwrap();
        let dir_path = dir.path().to_path_buf();
        let err = extract_archive_entries_with_limits(
            std::io::Cursor::new(tar_bytes),
            &dir_path,
            "test: ",
            None,
            Some(1),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("entry limit 1 exceeded"),
            "unexpected error: {err:#}"
        );
    }

    fn cbom_test_finding() -> Finding {
        Finding {
            source_type: "binary".to_string(),
            file_path: "sample.bin".to_string(),
            layer_id: None,
            offset: Some("0x10".to_string()),
            matched_signature: "TEST_SIG".to_string(),
            algorithm: "AES".to_string(),
            severity: "info".to_string(),
            confidence: "high".to_string(),
            evidence: "matched constant bytes 637c777bf26b6fc5".to_string(),
            scanner: "binary-signature-engine".to_string(),
        }
    }

    #[test]
    fn default_cbom_map_emits_contract_fields_and_nullable_values() {
        let map = default_field_map();
        let mapped = map_finding(&cbom_test_finding(), &map).unwrap();
        let object = mapped.as_object().unwrap();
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
            ]
        );
        assert_eq!(object["source"], "binary");
        assert_eq!(object["file"], "sample.bin");
        assert_eq!(object["host"], Value::Null);
        assert_eq!(object["line"], Value::Null);
        assert_eq!(object["library"], Value::Null);
        assert_eq!(object["key_size"], Value::Null);
        assert_eq!(object["algorithm"], "AES");
        assert_eq!(object["severity"], "info");
        assert_eq!(object["offset"], "0x10");
        assert_eq!(object["matched_signature"], "TEST_SIG");
        assert_eq!(object["confidence"], "high");
        assert_eq!(
            object["evidence"],
            "matched constant bytes 637c777bf26b6fc5"
        );
        assert_eq!(object["scanner"], "binary-signature-engine");
    }

    #[test]
    fn default_cbom_map_omits_absent_optional_fields_and_keeps_layer_id() {
        let map = default_field_map();
        let mut finding = cbom_test_finding();
        finding.offset = None;
        let mapped = map_finding(&finding, &map).unwrap();
        assert!(mapped.get("offset").is_none());
        assert!(mapped.get("layer_id").is_none());

        finding.layer_id = Some("layer_a".to_string());
        let mapped = map_finding(&finding, &map).unwrap();
        assert_eq!(mapped["layer_id"], "layer_a");
        assert!(mapped.get("offset").is_none());
    }

    #[test]
    fn default_cbom_map_normalizes_all_severities() {
        let map = default_field_map();
        for (input, expected) in [
            ("info", "info"),
            ("warning", "medium"),
            ("high", "high"),
            ("critical", "unknown"),
            ("medium", "unknown"),
            ("low", "unknown"),
            ("unknown", "unknown"),
            ("something-else", "unknown"),
        ] {
            let mut finding = cbom_test_finding();
            finding.severity = input.to_string();
            let mapped = map_finding(&finding, &map).unwrap();
            assert_eq!(mapped["severity"], expected, "input severity: {input}");
            assert!(
                matches!(
                    expected,
                    "critical" | "high" | "medium" | "low" | "info" | "unknown"
                ),
                "unexpected mapped severity: {expected}"
            );
        }
    }

    #[test]
    fn archive_paths_join_explicit_components_with_forward_slashes() {
        assert_eq!(
            join_archive_path_components(["usr", "lib", "liba.so"]),
            "usr/lib/liba.so"
        );
        assert_eq!(
            join_archive_path_components(["opt", "demo", "app.bin"]),
            "opt/demo/app.bin"
        );
        assert_eq!(
            join_archive_path_components(["single-file.bin"]),
            "single-file.bin"
        );

        let root = Path::new("extract-root");
        let entry = root.join("usr").join("lib").join("liba.so");
        assert_eq!(archive_entry_file_path(&entry, root), "usr/lib/liba.so");
    }
}
