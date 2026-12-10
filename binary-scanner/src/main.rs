use anyhow::{Context, Result};
use clap::Parser;
use goblin::Object;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tar::Archive;
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(name = "binary-signature-engine", about = "Scan binaries and container layers for crypto signatures")]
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
}

#[derive(Debug, Deserialize)]
struct SignatureDb {
    signatures: Vec<ByteSignature>,
    #[serde(default)]
    symbols: Vec<SymbolSignature>,
}

#[derive(Debug, Deserialize, Clone)]
struct ByteSignature {
    id: String,
    algorithm: String,
    #[serde(rename = "type")]
    kind: String,
    pattern_hex: String,
    severity: String,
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

fn load_db(path: &Path) -> Result<SignatureDb> {
    let data = fs::read_to_string(path).with_context(|| format!("reading signature db {}", path.display()))?;
    let db: SignatureDb = serde_json::from_str(&data).context("parsing signature db")?;
    Ok(db)
}

fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn scan_bytes_for_signatures(bytes: &[u8], file_path: &str, layer_id: Option<&str>, db: &SignatureDb, out: &mut Vec<Finding>) {
    for sig in &db.signatures {
        let pattern = match hex::decode(&sig.pattern_hex) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pattern.is_empty() { continue; }
        for (idx, window) in bytes.windows(pattern.len()).enumerate() {
            if window == pattern.as_slice() {
                out.push(Finding {
                    source_type: if layer_id.is_some() { "container_layer".to_string() } else { "binary".to_string() },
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

fn scan_elf_symbols(bytes: &[u8], file_path: &str, layer_id: Option<&str>, db: &SignatureDb, out: &mut Vec<Finding>) {
    let elf = match goblin::elf::Elf::parse(bytes) {
        Ok(e) => e,
        Err(_) => return,
    };

    let mut names: Vec<String> = Vec::new();
    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() { names.push(name.to_string()); }
        }
    }
    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() { names.push(name.to_string()); }
        }
    }

    for sym_sig in &db.symbols {
        if names.iter().any(|n| n == &sym_sig.symbol || n.contains(&sym_sig.symbol)) {
            out.push(Finding {
                source_type: if layer_id.is_some() { "container_layer".to_string() } else { "binary".to_string() },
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

fn scan_binary_bytes(bytes: &[u8], file_path: &str, layer_id: Option<&str>, db: &SignatureDb, out: &mut Vec<Finding>) {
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
    if bytes.is_empty() { return false; }
    let sample = &bytes[..bytes.len().min(1024)];
    let non_text = sample.iter().filter(|b| {
        let b = **b;
        !(b == 9 || b == 10 || b == 13 || (32..=126).contains(&b))
    }).count();
    non_text > sample.len() / 10
}

fn scan_regular_file(path: &Path, db: &SignatureDb, out: &mut Vec<Finding>) {
    let bytes = match read_file_bytes(path) {
        Ok(b) => b,
        Err(e) => { eprintln!("[warn] skipping {}: {}", path.display(), e); return; }
    };
    if !is_probably_binary(&bytes) { return; }
    scan_binary_bytes(&bytes, &path.display().to_string(), None, db, out);
}

fn scan_dir(path: &Path, db: &SignatureDb, out: &mut Vec<Finding>) {
    for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            scan_regular_file(entry.path(), db, out);
        }
    }
}

fn scan_tar_layers(tar_path: &Path, db: &SignatureDb, out: &mut Vec<Finding>) -> Result<()> {
    // docker save produces a tar containing manifests and layer tars (e.g., <id>/layer.tar or */layer.tar)
    let f = File::open(tar_path).with_context(|| format!("open tar {}", tar_path.display()))?;
    let mut archive = Archive::new(f);
    let temp_dir = std::env::temp_dir().join(format!("cbom-scan-{}", std::process::id()));
    if temp_dir.exists() { let _ = fs::remove_dir_all(&temp_dir); }
    fs::create_dir_all(&temp_dir)?;

    // First pass: extract to temp
    let f2 = File::open(tar_path)?;
    let mut archive2 = Archive::new(f2);
    for entry in archive2.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_path_buf();
        let dest = temp_dir.join(&path);
        if let Some(parent) = dest.parent() { fs::create_dir_all(parent)?; }
        entry.unpack(&dest)?;
    }
    drop(archive);

    // Find layer tar files
    let mut layer_tars: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(&temp_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "layer.tar" || (name.ends_with(".tar") && entry.path().to_string_lossy().contains("layer")) {
                layer_tars.push(entry.path().to_path_buf());
            }
        }
    }

    // If no layer tars found, maybe the input tar itself is a plain tar of files - scan it directly.
    if layer_tars.is_empty() {
        for entry in WalkDir::new(&temp_dir).into_iter().filter_map(|e| e.ok()) {
            if entry.file_type().is_file() {
                let bytes = match read_file_bytes(entry.path()) { Ok(b) => b, Err(_) => continue };
                if !is_probably_binary(&bytes) { continue; }
                let rel = entry.path().strip_prefix(&temp_dir).unwrap_or(entry.path()).display().to_string();
                scan_binary_bytes(&bytes, &rel, Some("tar"), db, out);
            }
        }
        let _ = fs::remove_dir_all(&temp_dir);
        return Ok(());
    }

    for layer_tar in layer_tars {
        let layer_id = layer_tar.parent()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown-layer".to_string());
        let layer_dir = temp_dir.join(format!("_unpacked_{}", layer_id.replace(':', "_")));
        fs::create_dir_all(&layer_dir)?;
        let lf = match File::open(&layer_tar) { Ok(f) => f, Err(e) => { eprintln!("[warn] layer {}: {}", layer_id, e); continue; } };
        let mut larch = Archive::new(lf);
        for entry in larch.entries()? {
            let mut entry = match entry { Ok(e) => e, Err(e) => { eprintln!("[warn] layer entry: {}", e); continue; } };
            let dest = layer_dir.join(entry.path()?.to_path_buf());
            if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
            if let Err(e) = entry.unpack(&dest) { eprintln!("[warn] unpack {}: {}", dest.display(), e); continue; }
        }
        for entry in WalkDir::new(&layer_dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() { continue; }
            let bytes = match read_file_bytes(entry.path()) { Ok(b) => b, Err(_) => continue };
            if !is_probably_binary(&bytes) { continue; }
            let rel = entry.path().strip_prefix(&layer_dir).unwrap_or(entry.path()).display().to_string();
            scan_binary_bytes(&bytes, &rel, Some(&layer_id), db, out);
        }
    }

    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let db = load_db(&args.signatures)?;
    let mut findings: Vec<Finding> = Vec::new();

    let input = &args.input;
    if !input.exists() {
        anyhow::bail!("input not found: {}", input.display());
    }

    if input.is_file() {
        let name = input.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if name.ends_with(".tar") {
            scan_tar_layers(input, &db, &mut findings)?;
        } else {
            scan_regular_file(input, &db, &mut findings);
        }
    } else if input.is_dir() {
        scan_dir(input, &db, &mut findings);
    }

    let json = serde_json::to_string_pretty(&findings)?;
    if let Some(out_path) = args.output {
        fs::write(&out_path, &json).with_context(|| format!("write {}", out_path.display()))?;
        eprintln!("[ok] {} findings written to {}", findings.len(), out_path.display());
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
}
