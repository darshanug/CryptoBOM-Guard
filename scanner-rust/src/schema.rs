use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub source: String,
    pub host: Option<String>,
    pub file: String,
    pub line: usize,
    pub language: String,
    pub algorithm: String,
    pub key_size: Option<u64>,
    pub library: String,
    pub category: String,
    pub severity: String,
    pub rule_id: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkippedEntry {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanCompleteness {
    pub status: String,
    pub scanned_files: usize,
    pub visited_entries: usize,
    pub skipped_files: Vec<SkippedEntry>,
    pub parse_errors: Vec<SkippedEntry>,
    pub total_bytes_read: u64,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_visited_entries: usize,
    pub max_source_files: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub scanned_files: usize,
    pub total_findings: usize,
    pub scan_status: String,
    pub scan_completeness: ScanCompleteness,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct ScanLimits {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_visited_entries: usize,
    pub max_source_files: usize,
    pub max_depth: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 * 1024 * 1024,
            max_total_bytes: 128 * 1024 * 1024,
            max_visited_entries: 50_000,
            max_source_files: 10_000,
            max_depth: 64,
        }
    }
}

impl ScanLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_file_bytes == 0 {
            return Err("max_file_bytes must be a positive integer".into());
        }
        if self.max_total_bytes == 0 {
            return Err("max_total_bytes must be a positive integer".into());
        }
        if self.max_visited_entries == 0 {
            return Err("max_visited_entries must be a positive integer".into());
        }
        if self.max_source_files == 0 {
            return Err("max_source_files must be a positive integer".into());
        }
        if self.max_depth == 0 {
            return Err("max_depth must be a positive integer".into());
        }
        Ok(())
    }
}
