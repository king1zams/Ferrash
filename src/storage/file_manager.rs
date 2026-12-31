//! Manajemen penyimpanan aman Ferrash (`file_manager.rs`).
//!
//! Tanggung jawab keamanan:
//! - Memvalidasi nama file dan mencegah path traversal (`../`, `C:\`, symlink keluar folder).
//! - Menolak karakter ilegal & nama perangkat reserved Windows (`CON`, `NUL`, `COM1`, dll.).
//! - Mendeteksi konflik nama file duplikat sebelum menerima transfer.
//! - Menyelesaikan konflik hanya sesuai persetujuan eksplisit pengguna (`Rename`, `Replace`, `Cancel`).
//! - Menulis data ke file sementara `.ferrash-<uuid>.part` dan otomatis menghapusnya jika gagal/batal.

use crate::storage::win_security::{
    atomic_commit_file, available_disk_space, is_reparse_point_or_symlink,
};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Panjang maksimum nama file (dalam Unicode scalar values / code points) agar konsisten lintas platform.
pub const MAX_FILE_NAME_CHARS: usize = 200;
/// Margin ruang penyimpanan cadangan (32 MiB) agar sistem operasi tidak kehabisan ruang saat commit.
pub const DISK_SPACE_SAFETY_MARGIN_BYTES: u64 = 32 * 1024 * 1024;

/// Pilihan resolusi saat file dengan nama yang sama sudah ada di folder penyimpanan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Buat nama baru otomatis (misal `laporan (1).pdf`) tanpa menyentuh file lama.
    Rename,
    /// Timpa file lama (hanya jika pengguna menyetujui secara eksplisit).
    Replace,
    /// Batalkan penerimaan agar file lama tetap aman.
    Cancel,
}

impl ConflictResolution {
    pub fn label(self) -> &'static str {
        match self {
            ConflictResolution::Rename => "Simpan keduanya",
            ConflictResolution::Replace => "Ganti file lama",
            ConflictResolution::Cancel => "Batalkan",
        }
    }
}

/// Error keamanan atau operasi sistem file saat memvalidasi / menyimpan file masuk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSecurityError {
    InvalidFileName(String),
    PathTraversalBlocked(String),
    ConflictCancelled(String),
    Io(String),
}

impl fmt::Display for FileSecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileSecurityError::InvalidFileName(msg) => write!(f, "Invalid file name: {msg}"),
            FileSecurityError::PathTraversalBlocked(msg) => {
                write!(f, "Blocked unsafe file path: {msg}")
            }
            FileSecurityError::ConflictCancelled(name) => {
                write!(
                    f,
                    "File '{name}' already exists and overwrite was cancelled."
                )
            }
            FileSecurityError::Io(msg) => write!(f, "File storage error: {msg}"),
        }
    }
}

impl std::error::Error for FileSecurityError {}

/// Daftar nama file terlarang pada Windows (case-insensitive, dengan atau tanpa ekstensi).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Batas wajar panjang total relative_path untuk mencegah DoS manifest (precheck MAX_PATH/PATH_MAX
/// yang sebenarnya dilakukan terhadap panjang path absolut tujuan per platform pada `validate_manifest_paths_and_collisions` — R8).
pub const MAX_RELATIVE_PATH_CHARS: usize = 1024;
/// Batas byte UTF-8 per komponen path agar aman pada NTFS, ext4, dan F2FS (`NAME_MAX = 255`).
pub const MAX_PATH_COMPONENT_BYTES: usize = 255;
#[cfg(windows)]
const MAX_WINDOWS_ABS_PATH_UTF16: usize = 258;
#[cfg(windows)]
const FERRASH_TEMP_PART_NAME_LEN: usize = 49; // ".ferrash-" (9) + UUID (36) + ".part" (5) = 50 -> reserve 49+1
#[cfg(not(windows))]
const MAX_UNIX_ABS_PATH_BYTES: usize = 4000;

/// Karakter yang dilarang pada nama file Windows.
const FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

/// Memvalidasi nama file tunggal yang diterima dari peer jarak jauh.
/// Menolak path separator, `..`, karakter kontrol, dan nama reserved Windows.
pub fn validate_file_name(raw: &str) -> Result<String, FileSecurityError> {
    if raw.is_empty() {
        return Err(FileSecurityError::InvalidFileName(
            "file name is empty".to_string(),
        ));
    }

    if raw.chars().count() > MAX_FILE_NAME_CHARS || raw.len() > MAX_PATH_COMPONENT_BYTES {
        return Err(FileSecurityError::InvalidFileName(format!(
            "file name exceeds {MAX_FILE_NAME_CHARS} characters or {MAX_PATH_COMPONENT_BYTES} UTF-8 bytes"
        )));
    }

    if raw
        .chars()
        .any(|c| c.is_control() || c == '\0' || is_spoofing_unicode_char(c) || is_disallowed_whitespace(c))
    {
        return Err(FileSecurityError::InvalidFileName(
            "file name contains control, NBSP/special whitespace, BiDi override, or zero-width characters"
                .to_string(),
        ));
    }

    if raw.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "file name contains path separators or forbidden characters".to_string(),
        ));
    }

    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(FileSecurityError::PathTraversalBlocked(
            "relative traversal sequence '..' is not allowed".to_string(),
        ));
    }

    // Tolak pola nama file temp internal Ferrash agar manifest tidak pernah bisa bertabrakan dengan `.part`.
    if is_reserved_ferrash_temp_name(raw) {
        return Err(FileSecurityError::InvalidFileName(format!(
            "'{raw}' matches reserved Ferrash temporary file pattern"
        )));
    }

    // Windows menolak nama file yang diakhiri spasi atau titik.
    if raw.ends_with('.') || raw.ends_with(' ') || raw.starts_with(' ') {
        return Err(FileSecurityError::InvalidFileName(
            "file name cannot start/end with space or end with a dot".to_string(),
        ));
    }

    // Cek komponen Path agar 100% pasti hanya terdiri dari satu `Component::Normal`.
    let path = Path::new(raw);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(FileSecurityError::PathTraversalBlocked(
                "file name must be a single normal path component".to_string(),
            ));
        }
    }

    // Cek nama reserved Windows pada stem (bagian sebelum titik pertama).
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(FileSecurityError::InvalidFileName(format!(
            "'{raw}' is a reserved Windows device name"
        )));
    }

    Ok(raw.to_string())
}

/// Memvalidasi path relatif untuk transfer folder (contoh: `"Liburan/Hari1/foto.jpg"`).
/// Menolak path kosong, `..`, path absolut (`C:\`, `/etc`), backslash `\`,
/// dan nama reserved Windows pada setiap segmen folder/file.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf, FileSecurityError> {
    if raw.is_empty() {
        return Err(FileSecurityError::InvalidFileName(
            "relative path is empty".to_string(),
        ));
    }

    if raw.chars().count() > MAX_RELATIVE_PATH_CHARS {
        return Err(FileSecurityError::InvalidFileName(format!(
            "relative path exceeds maximum length of {MAX_RELATIVE_PATH_CHARS} characters"
        )));
    }

    if raw.contains('\\') || raw.starts_with('/') {
        return Err(FileSecurityError::PathTraversalBlocked(
            "relative path must use '/' and cannot be absolute".to_string(),
        ));
    }

    let mut clean = PathBuf::new();
    let mut depth = 0usize;

    for segment in raw.split('/') {
        let valid_segment = validate_file_name(segment)?;
        clean.push(valid_segment);
        depth += 1;
    }

    if depth == 0 || depth > 20 {
        return Err(FileSecurityError::PathTraversalBlocked(
            "relative path depth is invalid or too deep (max 20)".to_string(),
        ));
    }

    Ok(clean)
}

/// Rejects Unicode BiDi override/isolate spoofing chars (e.g., U+202E RLO) and invisible zero-width chars.
pub fn is_spoofing_unicode_char(c: char) -> bool {
    matches!(
        c as u32,
        0x202A..=0x202E
            | 0x2066..=0x2069
            | 0x200B..=0x200F
            | 0x061C
            | 0xFEFF
    )
}

/// Rejects NBSP (`U+00A0`) and other non-ASCII whitespace lookalikes used for filename spoofing (F12).
pub fn is_disallowed_whitespace(c: char) -> bool {
    matches!(
        c as u32,
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000
    )
}

/// Canonicalizes a relative destination path for cross-platform duplicate/collision detection (R8):
/// applies full Unicode NFC normalization (`icu_normalizer::ComposingNormalizer`) across all scripts
/// (Latin, Greek, Cyrillic, Vietnamese, Hangul, etc.) followed by Unicode case folding.
pub fn normalize_collision_key(rel_path: &str) -> String {
    let normalizer = icu_normalizer::ComposingNormalizer::new_nfc();
    normalizer.normalize(rel_path).to_lowercase()
}

/// Validates an entire transfer manifest BEFORE approval (F12 / R8):
/// - Rejects case-insensitive & full Unicode NFC/NFD duplicate destination paths within the same batch
/// - Rejects file-vs-directory path collisions (`"a"` and `"a/b.txt"`)
/// - Enforces platform-aware absolute destination path length pre-check (Windows `MAX_PATH` UTF-16
///   including `.ferrash-<uuid>.part` staging path; Unix `PATH_MAX` bytes) rather than a blind 240-char cap
/// - Rejects destinations colliding with an existing directory on disk (or file blocking a subdir)
pub fn validate_manifest_paths_and_collisions(
    save_dir: &Path,
    entries: &[(String, Option<String>)],
) -> Result<(), FileSecurityError> {
    use std::collections::HashSet;

    let mut seen_files: HashSet<String> = HashSet::with_capacity(entries.len());
    let mut seen_dirs: HashSet<String> = HashSet::new();
    #[cfg(windows)]
    let save_dir_utf16 = save_dir.to_string_lossy().encode_utf16().count();
    #[cfg(not(windows))]
    let save_dir_bytes = save_dir.as_os_str().as_encoded_bytes().len();

    // First pass: validate syntax, platform absolute length, duplicates, and collect directory prefixes.
    let mut normalized_paths: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for (name, rel_opt) in entries {
        validate_file_name(name)?;
        let effective_rel = match rel_opt.as_deref() {
            Some(rel) => {
                let clean = validate_relative_path(rel)?;
                let leaf = clean.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if leaf != name {
                    return Err(FileSecurityError::InvalidFileName(format!(
                        "relative_path leaf '{leaf}' does not match file name '{name}'"
                    )));
                }
                rel.to_string()
            }
            None => name.clone(),
        };

        if effective_rel.chars().count() > MAX_RELATIVE_PATH_CHARS {
            return Err(FileSecurityError::InvalidFileName(format!(
                "relative path '{effective_rel}' exceeds maximum length ({MAX_RELATIVE_PATH_CHARS} chars)"
            )));
        }
        #[cfg(windows)]
        {
            // Check BOTH final absolute destination path and `.ferrash-<uuid>.part` staging path
            // against Win32 MAX_PATH (258 usable UTF-16 code units) so legitimate deep folders that
            // fit on this machine are accepted while paths that would fail mid-transfer are rejected pre-approval (R8).
            let rel_utf16 = effective_rel.encode_utf16().count();
            let final_utf16 = save_dir_utf16.saturating_add(1).saturating_add(rel_utf16);
            let parent_utf16 = match effective_rel.rsplit_once('/') {
                Some((parent, _)) => parent.encode_utf16().count().saturating_add(1),
                None => 0,
            };
            let staging_utf16 = save_dir_utf16
                .saturating_add(1)
                .saturating_add(parent_utf16)
                .saturating_add(FERRASH_TEMP_PART_NAME_LEN + 1);
            if final_utf16 > MAX_WINDOWS_ABS_PATH_UTF16 || staging_utf16 > MAX_WINDOWS_ABS_PATH_UTF16 {
                return Err(FileSecurityError::InvalidFileName(format!(
                    "destination path length ({}) exceeds safe Windows MAX_PATH limit ({MAX_WINDOWS_ABS_PATH_UTF16})",
                    final_utf16.max(staging_utf16)
                )));
            }
        }
        #[cfg(not(windows))]
        {
            let combined_bytes = save_dir_bytes.saturating_add(1).saturating_add(effective_rel.len());
            if combined_bytes > MAX_UNIX_ABS_PATH_BYTES {
                return Err(FileSecurityError::InvalidFileName(format!(
                    "destination absolute path length ({combined_bytes} bytes) exceeds safe limit ({MAX_UNIX_ABS_PATH_BYTES} bytes)"
                )));
            }
        }

        let norm = normalize_collision_key(&effective_rel);
        if !seen_files.insert(norm.clone()) {
            return Err(FileSecurityError::InvalidFileName(format!(
                "duplicate or case/Unicode-colliding destination path '{effective_rel}' in manifest"
            )));
        }

        // Record every intermediate directory prefix for file-vs-dir collision checking.
        let segments: Vec<&str> = effective_rel.split('/').collect();
        if segments.len() > 1 {
            let mut prefix = String::new();
            for seg in &segments[..segments.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                seen_dirs.insert(normalize_collision_key(&prefix));
            }
        }
        normalized_paths.push((effective_rel, norm));
    }

    // Second pass: check file-vs-dir collisions within batch AND against existing filesystem entries.
    for (effective_rel, norm) in &normalized_paths {
        if seen_dirs.contains(norm) {
            return Err(FileSecurityError::InvalidFileName(format!(
                "file-vs-directory collision in manifest for '{effective_rel}'"
            )));
        }
        // Check against existing filesystem entries inside save_dir when save_dir already exists.
        if save_dir.exists() {
            let mut cursor = save_dir.to_path_buf();
            let segments: Vec<&str> = effective_rel.split('/').collect();
            for (i, seg) in segments.iter().enumerate() {
                cursor.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                    let is_last = i + 1 == segments.len();
                    if is_last && meta.is_dir() {
                        return Err(FileSecurityError::InvalidFileName(format!(
                            "destination '{effective_rel}' collides with an existing directory"
                        )));
                    }
                    if !is_last && !meta.is_dir() {
                        return Err(FileSecurityError::InvalidFileName(format!(
                            "parent path of '{effective_rel}' collides with an existing file"
                        )));
                    }
                } else {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Removes newly created empty subdirectories in reverse order (deepest first) after a failed/cancelled transfer.
pub fn cleanup_empty_created_dirs(created_dirs: &[PathBuf]) {
    for dir in created_dirs.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Like `resolve_safe_subdirectory`, but also records any newly created directories into `created_dirs`
/// so callers can cleanly remove empty directory trees if the transfer fails or is cancelled (F12).
pub fn resolve_safe_subdirectory_tracking(
    base_dir: &Path,
    relative_path: &str,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(PathBuf, String), FileSecurityError> {
    let rel = validate_relative_path(relative_path)?;
    let canonical_base = ensure_receive_dir(base_dir)?;

    let file_name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FileSecurityError::InvalidFileName("missing file name".to_string()))?
        .to_string();

    let mut current = canonical_base.clone();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "non-normal path component in relative_path".to_string(),
                ));
            };
            current.push(seg);
            if current.exists() {
                if is_reparse_point_or_symlink(&current) {
                    return Err(FileSecurityError::PathTraversalBlocked(format!(
                        "directory '{}' is a symlink or junction outside sandbox",
                        current.display()
                    )));
                }
            } else {
                std::fs::create_dir(&current).map_err(|e| {
                    FileSecurityError::Io(format!(
                        "cannot create subdirectory '{}': {e}",
                        current.display()
                    ))
                })?;
                created_dirs.push(current.clone());
            }
            let canonical_cur = std::fs::canonicalize(&current).map_err(|e| {
                FileSecurityError::Io(format!("cannot canonicalize subdirectory: {e}"))
            })?;
            if !canonical_cur.starts_with(&canonical_base) {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "resolved subdirectory escapes receive root".to_string(),
                ));
            }
            current = canonical_cur;
        }
    }

    Ok((current, file_name))
}

/// Validates and prepares a safe subdirectory inside `base_dir` for a validated `relative_path`,
/// rejecting symlinks and Windows NTFS junctions/reparse points at every intermediate segment.
pub fn resolve_safe_subdirectory(
    base_dir: &Path,
    relative_path: &str,
) -> Result<(PathBuf, String), FileSecurityError> {
    let rel = validate_relative_path(relative_path)?;
    let canonical_base = ensure_receive_dir(base_dir)?;

    let file_name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FileSecurityError::InvalidFileName("missing file name".to_string()))?
        .to_string();

    let mut current = canonical_base.clone();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "non-normal path component in relative_path".to_string(),
                ));
            };
            current.push(seg);
            if current.exists() {
                if is_reparse_point_or_symlink(&current) {
                    return Err(FileSecurityError::PathTraversalBlocked(format!(
                        "directory '{}' is a symlink or junction outside sandbox",
                        current.display()
                    )));
                }
            } else {
                std::fs::create_dir(&current).map_err(|e| {
                    FileSecurityError::Io(format!(
                        "cannot create subdirectory '{}': {e}",
                        current.display()
                    ))
                })?;
            }
            let canonical_cur = std::fs::canonicalize(&current).map_err(|e| {
                FileSecurityError::Io(format!("cannot canonicalize subdirectory: {e}"))
            })?;
            if !canonical_cur.starts_with(&canonical_base) {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "resolved subdirectory escapes receive root".to_string(),
                ));
            }
            current = canonical_cur;
        }
    }

    Ok((current, file_name))
}

/// Returns true if `name` matches Ferrash's internal temporary partial file pattern (`.ferrash-*.part`).
pub fn is_reserved_ferrash_temp_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".ferrash-") && lower.ends_with(".part")
}

/// Checks whether the destination volume has enough free space for `required_bytes` plus safety margin.
pub fn check_sufficient_disk_space(
    base_dir: &Path,
    required_bytes: u64,
) -> Result<(), FileSecurityError> {
    check_sufficient_disk_space_with_reserved(base_dir, required_bytes, 0)
}

/// Checks whether the destination volume has enough free space accounting for `already_reserved_bytes`
/// from concurrent active transfers plus safety margin. Rejects arithmetic overflow fail-closed.
pub fn check_sufficient_disk_space_with_reserved(
    base_dir: &Path,
    required_bytes: u64,
    already_reserved_bytes: u64,
) -> Result<(), FileSecurityError> {
    let canonical_base = ensure_receive_dir(base_dir)?;
    let free = available_disk_space(&canonical_base).map_err(|e| {
        FileSecurityError::Io(format!("cannot query available disk space: {e}"))
    })?;
    let needed = required_bytes
        .checked_add(already_reserved_bytes)
        .and_then(|v| v.checked_add(DISK_SPACE_SAFETY_MARGIN_BYTES))
        .ok_or_else(|| {
            FileSecurityError::Io(
                "insufficient storage: requested transfer size overflows capacity check"
                    .to_string(),
            )
        })?;
    if free < needed {
        return Err(FileSecurityError::Io(format!(
            "insufficient storage: need {needed} bytes, available {free} bytes"
        )));
    }
    Ok(())
}

/// Re-verifies that `path`'s parent directory chain inside `save_root` contains no symlinks/junctions
/// and canonicalizes inside `save_root`.
pub fn verify_parent_contained_no_reparse(
    save_root: &Path,
    path: &Path,
) -> Result<PathBuf, FileSecurityError> {
    let canonical_root = ensure_receive_dir(save_root)?;
    let Some(parent) = path.parent() else {
        return Err(FileSecurityError::PathTraversalBlocked(
            "target path has no parent".to_string(),
        ));
    };
    if is_reparse_point_or_symlink(parent) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "target parent directory is a symlink or reparse point".to_string(),
        ));
    }
    let canonical_parent = std::fs::canonicalize(parent).map_err(|e| {
        FileSecurityError::Io(format!("cannot canonicalize target parent directory: {e}"))
    })?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "target parent escapes allowed receive directory".to_string(),
        ));
    }
    // Walk every intermediate directory component between canonical_root and canonical_parent.
    if let Ok(rel_dirs) = canonical_parent.strip_prefix(&canonical_root) {
        let mut cursor = canonical_root.clone();
        for comp in rel_dirs.components() {
            let Component::Normal(seg) = comp else {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "non-normal path component in parent chain".to_string(),
                ));
            };
            cursor.push(seg);
            if is_reparse_point_or_symlink(&cursor) {
                return Err(FileSecurityError::PathTraversalBlocked(format!(
                    "intermediate directory '{}' is a symlink or junction",
                    cursor.display()
                )));
            }
        }
    }
    Ok(canonical_parent)
}

/// Atomically creates a brand-new partial file using `create_new(true)` (`O_EXCL`),
/// refusing to overwrite existing files or follow symlinks/junctions.
pub fn open_fresh_part_file(
    save_root: &Path,
    part_path: &Path,
) -> Result<std::fs::File, FileSecurityError> {
    verify_parent_contained_no_reparse(save_root, part_path)?;
    if is_reparse_point_or_symlink(part_path) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "partial file path is a symlink or reparse point".to_string(),
        ));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part_path)
        .map_err(|e| FileSecurityError::Io(format!("cannot create partial file: {e}")))
}

/// Safely opens an existing regular partial file for resume, refusing symlinks/junctions
/// or paths escaping `save_root`, and seeks/truncates to `expected_offset`.
pub fn open_resume_part_file(
    save_root: &Path,
    part_path: &Path,
    expected_offset: u64,
) -> Result<std::fs::File, FileSecurityError> {
    use std::io::{Seek, SeekFrom};
    verify_parent_contained_no_reparse(save_root, part_path)?;
    if is_reparse_point_or_symlink(part_path) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "resume partial file is a symlink or reparse point".to_string(),
        ));
    }
    let meta = std::fs::symlink_metadata(part_path).map_err(|e| {
        FileSecurityError::Io(format!("cannot inspect resume partial file: {e}"))
    })?;
    if !meta.file_type().is_file() {
        return Err(FileSecurityError::PathTraversalBlocked(
            "resume partial path is not a regular file".to_string(),
        ));
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(part_path)
        .map_err(|e| FileSecurityError::Io(format!("cannot open resume partial file: {e}")))?;
    f.seek(SeekFrom::Start(expected_offset))
        .map_err(|e| FileSecurityError::Io(format!("cannot seek resume partial file: {e}")))?;
    f.set_len(expected_offset)
        .map_err(|e| FileSecurityError::Io(format!("cannot truncate resume partial file: {e}")))?;
    Ok(f)
}

/// Re-validates containment and symlink/junction invariants on both `part_path` and `destination`
/// immediately before performing the atomic commit (`MoveFileExW` on Windows).
pub fn safe_commit_part_file(
    save_root: &Path,
    part_path: &Path,
    destination: &Path,
    allow_replace: bool,
) -> Result<(), FileSecurityError> {
    let dest_parent = verify_parent_contained_no_reparse(save_root, destination)?;
    let part_parent = verify_parent_contained_no_reparse(save_root, part_path)?;
    if part_parent != dest_parent {
        return Err(FileSecurityError::PathTraversalBlocked(
            "partial file parent does not match destination parent".to_string(),
        ));
    }
    if is_reparse_point_or_symlink(part_path) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "partial file is a symlink or reparse point".to_string(),
        ));
    }
    if is_reparse_point_or_symlink(destination) {
        return Err(FileSecurityError::PathTraversalBlocked(
            "destination file is a symlink or reparse point".to_string(),
        ));
    }
    if destination.exists() && !allow_replace {
        let name = destination
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "target".to_string());
        return Err(FileSecurityError::ConflictCancelled(name));
    }
    atomic_commit_file(part_path, destination, allow_replace).map_err(|e| {
        FileSecurityError::Io(format!(
            "failed to finalize received file '{}': {e}",
            destination.display()
        ))
    })
}

/// Checks existing file conflicts taking optional `relative_path` into account.
pub fn find_existing_conflicts_with_relpaths(
    base_dir: &Path,
    entries: &[(String, Option<String>)],
) -> Vec<String> {
    entries
        .iter()
        .filter_map(|(name, rel_opt)| {
            if let Some(rel) = rel_opt.as_deref() {
                if let Ok(rel_path) = validate_relative_path(rel) {
                    if base_dir.join(rel_path).exists() {
                        return Some(rel.to_string());
                    }
                }
                None
            } else if let Ok(valid) = validate_file_name(name) {
                if base_dir.join(valid).exists() {
                    Some(name.clone())
                } else {
                    None
                }
            } else {
                None
            }
        })
        .collect()
}

/// Memastikan direktori tujuan ada dan mengembalikan path canonical untuk validasi sandbox.
pub fn ensure_receive_dir(base_dir: &Path) -> Result<PathBuf, FileSecurityError> {
    std::fs::create_dir_all(base_dir).map_err(|e| {
        FileSecurityError::Io(format!(
            "cannot prepare download folder '{}': {e}",
            base_dir.display()
        ))
    })?;

    std::fs::canonicalize(base_dir).map_err(|e| {
        FileSecurityError::Io(format!(
            "cannot resolve download folder '{}': {e}",
            base_dir.display()
        ))
    })
}

/// Memeriksa daftar nama file masuk mana saja yang sudah ada di folder penyimpanan.
pub fn find_existing_conflicts(base_dir: &Path, file_names: &[String]) -> Vec<String> {
    file_names
        .iter()
        .filter(|name| {
            if let Ok(valid) = validate_file_name(name) {
                base_dir.join(valid).exists()
            } else {
                false
            }
        })
        .cloned()
        .collect()
}

/// Menentukan path tujuan akhir yang aman di dalam `base_dir` dengan menangani duplikat.
pub fn resolve_safe_destination(
    base_dir: &Path,
    raw_file_name: &str,
    resolution: ConflictResolution,
) -> Result<PathBuf, FileSecurityError> {
    let safe_name = validate_file_name(raw_file_name)?;
    let canonical_base = ensure_receive_dir(base_dir)?;

    let initial_candidate = canonical_base.join(&safe_name);
    verify_inside_base(&canonical_base, &initial_candidate)?;

    if !initial_candidate.exists() {
        return Ok(initial_candidate);
    }

    match resolution {
        ConflictResolution::Replace => Ok(initial_candidate),
        ConflictResolution::Cancel => Err(FileSecurityError::ConflictCancelled(safe_name)),
        ConflictResolution::Rename => {
            let (stem, ext) = split_stem_and_extension(&safe_name);
            for counter in 1u32..=9999 {
                let candidate_name = if let Some(ext) = ext {
                    format!("{stem} ({counter}).{ext}")
                } else {
                    format!("{stem} ({counter})")
                };
                let candidate_path = canonical_base.join(&candidate_name);
                verify_inside_base(&canonical_base, &candidate_path)?;
                if !candidate_path.exists() {
                    return Ok(candidate_path);
                }
            }

            Err(FileSecurityError::Io(format!(
                "too many duplicate files named '{safe_name}'"
            )))
        }
    }
}

/// Memverifikasi bahwa `candidate` berada langsung di dalam `canonical_base`.
fn verify_inside_base(canonical_base: &Path, candidate: &Path) -> Result<(), FileSecurityError> {
    let Some(parent) = candidate.parent() else {
        return Err(FileSecurityError::PathTraversalBlocked(
            "target path has no parent".to_string(),
        ));
    };

    if parent != canonical_base {
        return Err(FileSecurityError::PathTraversalBlocked(
            "target path escapes allowed receive directory".to_string(),
        ));
    }

    Ok(())
}

/// Memisahkan nama dasar dan ekstensi untuk penamaan ulang (`photo.jpg` -> `("photo", Some("jpg"))`).
fn split_stem_and_extension(file_name: &str) -> (&str, Option<&str>) {
    let path = Path::new(file_name);
    let ext = path.extension().and_then(|e| e.to_str());
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);

    match ext {
        Some(e) if !e.is_empty() && !stem.is_empty() => (stem, Some(e)),
        _ => (file_name, None),
    }
}

/// Penjaga file sementara (`.ferrash-<uuid>.part`) di dalam folder penerimaan.
///
/// Jika tidak di-`commit_to(...)` (misalnya karena cancel, SHA-256 gagal, atau koneksi putus),
/// file sementara akan **otomatis dihapus** saat guard ini di-drop.
pub struct TempFileGuard {
    temp_path: PathBuf,
    committed: bool,
}

impl TempFileGuard {
    /// Membuat path file sementara unik di dalam `base_dir` yang sudah divalidasi.
    pub fn new_in(base_dir: &Path) -> Result<Self, FileSecurityError> {
        let canonical_base = ensure_receive_dir(base_dir)?;
        let temp_name = format!(".ferrash-{}.part", Uuid::new_v4());
        let temp_path = canonical_base.join(temp_name);
        verify_inside_base(&canonical_base, &temp_path)?;

        Ok(Self {
            temp_path,
            committed: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.temp_path
    }

    /// Memindahkan file sementara ke tujuan final setelah verifikasi SHA-256 lulus.
    /// Pada Windows, jika `Replace` dipilih dan file tujuan sudah ada, file lama dihapus dulu
    /// tepat sebelum `rename` agar atomisitas dan konsistensi tetap terjaga.
    pub fn commit_to(
        mut self,
        destination: &Path,
        allow_replace: bool,
    ) -> Result<(), FileSecurityError> {
        if let Some(parent) = destination.parent() {
            if is_reparse_point_or_symlink(parent) {
                return Err(FileSecurityError::PathTraversalBlocked(
                    "destination parent is a symlink or reparse point".to_string(),
                ));
            }
        }
        if destination.exists() && is_reparse_point_or_symlink(destination) {
            return Err(FileSecurityError::PathTraversalBlocked(
                "destination file is a symlink or reparse point".to_string(),
            ));
        }
        if destination.exists() && !allow_replace {
            let name = destination
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "target".to_string());
            return Err(FileSecurityError::ConflictCancelled(name));
        }

        atomic_commit_file(&self.temp_path, destination, allow_replace).map_err(|e| {
            FileSecurityError::Io(format!(
                "failed to finalize received file '{}': {e}",
                destination.display()
            ))
        })?;

        self.committed = true;
        Ok(())
    }

    /// Menghapus file sementara secara eksplisit (misal saat cancel atau checksum mismatch).
    pub fn abort(mut self) {
        self.cleanup_now();
        self.committed = true;
    }

    fn cleanup_now(&self) {
        if self.temp_path.exists() {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.cleanup_now();
        }
    }
}
