use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as UnixMetadataExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as WinMetadataExt;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn is_within_root(candidate: &Path, canon_root: &Path) -> bool {
    let Ok(resolved) = fs::canonicalize(candidate) else {
        return false;
    };
    resolved == canon_root || resolved.starts_with(canon_root)
}

pub fn to_posix_rel(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn read_bounded_utf8(
    path: &Path,
    max_file_bytes: u64,
    canon_root: Option<&Path>,
) -> (Option<String>, Option<String>, u64) {
    if is_reparse_point(path) {
        return (
            None,
            Some("symlink-or-reparse-point-not-followed".into()),
            0,
        );
    }
    if let Some(root) = canon_root {
        if !is_within_root(path, root) {
            return (None, Some("outside-scan-root".into()), 0);
        }
    }

    let pre = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return (None, Some(format!("unreadable: {e}")), 0),
    };
    if !pre.file_type().is_file() {
        return (None, Some("not-a-regular-file".into()), 0);
    }
    if pre.len() > max_file_bytes {
        return (
            None,
            Some(format!(
                "oversized ({} bytes > limit {})",
                pre.len(),
                max_file_bytes
            )),
            0,
        );
    }

    let mut file = match open_no_follow(path) {
        Ok(f) => f,
        Err(e) => return (None, Some(format!("unreadable: {e}")), 0),
    };

    let post = match file.metadata() {
        Ok(m) => m,
        Err(e) => return (None, Some(format!("unreadable: {e}")), 0),
    };
    if !post.file_type().is_file() {
        return (None, Some("not-a-regular-file".into()), 0);
    }

    #[cfg(windows)]
    {
        if (post.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return (
                None,
                Some("symlink-or-reparse-point-not-followed".into()),
                0,
            );
        }
    }
    #[cfg(unix)]
    {
        if post.ino() != pre.ino() || post.dev() != pre.dev() {
            return (None, Some("file-replaced-during-open".into()), 0);
        }
    }

    let read_cap = max_file_bytes.saturating_add(1);
    let mut raw = Vec::new();
    let mut limited = (&mut file).take(read_cap);
    if let Err(e) = limited.read_to_end(&mut raw) {
        return (None, Some(format!("unreadable: {e}")), raw.len() as u64);
    }

    let consumed = raw.len() as u64;
    if consumed > max_file_bytes {
        return (
            None,
            Some(format!("grew-during-read (>{max_file_bytes} bytes)")),
            consumed,
        );
    }

    match String::from_utf8(raw) {
        Ok(text) => (Some(text), None, consumed),
        Err(e) => (None, Some(format!("invalid-utf8: {e}")), consumed),
    }
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    let flags = 0x20000 | 0x800; // O_NOFOLLOW | O_NONBLOCK
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let flags = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let flags = 0;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

pub fn is_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | "venv" | ".venv" | "__pycache__" | "vendor"
    )
}

pub fn sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf, bool)>, String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("walk-error: {e}"))?;
    let mut entries = Vec::new();
    for item in rd {
        let entry = item.map_err(|e| format!("walk-error: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let is_dir = fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        entries.push((name, path, is_dir));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}
