use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use cryptobom_ast_scanner::rules::LIBRARY;
use cryptobom_ast_scanner::scan_path_with_stats;
use cryptobom_ast_scanner::schema::ScanLimits;

#[derive(Parser, Debug)]
#[command(
    name = "scanner-rust",
    version,
    about = "CryptoBOM-Guard native Rust Tree-sitter AST scanner"
)]
struct Cli {
    /// File or directory to scan
    path: PathBuf,

    /// Write JSON report to this file instead of stdout
    #[arg(long)]
    out: Option<PathBuf>,

    /// Maximum source file size in bytes
    #[arg(long, default_value_t = 2 * 1024 * 1024)]
    max_file_bytes: u64,

    /// Maximum aggregate bytes scanned per directory
    #[arg(long, default_value_t = 128 * 1024 * 1024)]
    max_total_bytes: u64,

    /// Maximum filesystem entries visited
    #[arg(long, default_value_t = 50_000)]
    max_visited_entries: usize,

    /// Maximum supported source files scanned
    #[arg(long, default_value_t = 10_000)]
    max_source_files: usize,

    /// Maximum directory recursion depth
    #[arg(long, default_value_t = 64)]
    max_depth: usize,

    /// Exit 0 instead of 2 when scan_status is incomplete (preserves partial findings)
    #[arg(long)]
    allow_incomplete: bool,

    /// Deprecated alias (default behavior already exits with code 2 on incomplete scans)
    #[arg(long)]
    fail_on_incomplete: bool,
}

fn main() -> ExitCode {
    let args = Cli::parse();
    if !args.path.exists() {
        eprintln!("Path not found: {}", args.path.display());
        return ExitCode::from(2);
    }

    let limits = ScanLimits {
        max_file_bytes: args.max_file_bytes,
        max_total_bytes: args.max_total_bytes,
        max_visited_entries: args.max_visited_entries,
        max_source_files: args.max_source_files,
        max_depth: args.max_depth,
    };

    let report = match scan_path_with_stats(&args.path, &limits) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Invalid scanner configuration: {e}");
            return ExitCode::from(2);
        }
    };

    eprintln!(
        "Scanned {} source files, {} findings (status={}, skipped={}, parse_errors={})",
        report.scanned_files,
        report.total_findings,
        report.scan_status,
        report.scan_completeness.skipped_files.len(),
        report.scan_completeness.parse_errors.len(),
    );

    let mut sev_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &report.findings {
        *sev_counts.entry(&f.severity).or_insert(0) += 1;
    }
    for (sev, n) in sev_counts {
        eprintln!("  {:<9} {}", sev, n);
    }
    for f in &report.findings {
        if f.category == LIBRARY {
            continue;
        }
        let size = f.key_size.map(|b| format!("-{b}")).unwrap_or_default();
        eprintln!(
            "  [{}] {}:{}  {}{}  ({})",
            f.severity.to_ascii_uppercase(),
            f.file,
            f.line,
            f.algorithm,
            size,
            f.category
        );
    }

    let json = match serde_json::to_string_pretty(&report) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("JSON serialization failed: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(out_path) = &args.out {
        if let Err(e) = fs::write(out_path, &json) {
            eprintln!("Failed to write {}: {e}", out_path.display());
            return ExitCode::from(2);
        }
        eprintln!("JSON written to {}", out_path.display());
    } else {
        println!("{json}");
    }

    if report.scan_status != "complete" && !args.allow_incomplete {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
