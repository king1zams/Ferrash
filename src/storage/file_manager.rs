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
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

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

    if raw.chars().count() > MAX_FILE_NAME_CHARS {
        return Err(FileSecurityError::InvalidFileName(format!(
            "file name exceeds {MAX_FILE_NAME_CHARS} characters"
        )));
    }

    if raw.chars().any(|c| c.is_control() || c == '\0' || is_spoofing_unicode_char(c)) {
        return Err(FileSecurityError::InvalidFileName(
            "file name contains control, BiDi override, or zero-width characters".to_string(),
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

/// Checks whether the destination volume has enough free space for `required_bytes` plus safety margin.
pub fn check_sufficient_disk_space(
    base_dir: &Path,
    required_bytes: u64,
) -> Result<(), FileSecurityError> {
    let canonical_base = ensure_receive_dir(base_dir)?;
    let free = available_disk_space(&canonical_base).map_err(|e| {
        FileSecurityError::Io(format!("cannot query available disk space: {e}"))
    })?;
    let needed = required_bytes.saturating_add(DISK_SPACE_SAFETY_MARGIN_BYTES);
    if free < needed {
        return Err(FileSecurityError::Io(format!(
            "insufficient storage: need {needed} bytes, available {free} bytes"
        )));
    }
    Ok(())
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
