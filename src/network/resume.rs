//! Complete persisted resume subsystem for Ferrash Protocol v2 (`PROTOCOL.md` §5).
//!
//! Security & correctness guarantees:
//! - Transfers are keyed by composite `(authenticated_peer_fingerprint, transfer_id)` — never
//!   solely by untrusted sender-provided IDs.
//! - Resume tokens contain 256 bits of CSPRNG entropy, are bound to `(peer_fp, transfer_id,
//!   manifest_sha256, expires_at_unix)`, are compared in constant time, and are NEVER logged.
//! - Concurrent resume attempts for the same transfer are rejected (`E5004`).
//! - Existing `.part` files are verified by real SHA-256 over `[0..partial_len)` before resuming.
//! - Revoking a peer immediately purges its resume metadata and partial files.

use crate::network::errors::{log_security_or_net, ErrorCode, FerrashError};
use crate::network::protocol::{validate_device_id, validate_sha256_hex, MAX_FILE_SIZE_BYTES};
use crate::network::protocol_v2::{FileEntryV2, MAX_FILES_PER_TRANSFER_V2};
use crate::network::tls::{constant_time_eq, generate_csprng_hex_256};
use crate::network::transfer::digest_to_hex;
use crate::storage::file_manager::{
    is_reserved_ferrash_temp_name, validate_file_name, validate_relative_path,
    verify_parent_contained_no_reparse, ConflictResolution,
};
use crate::storage::win_security::{
    apply_owner_only_acl, atomic_commit_file, is_reparse_point_or_symlink,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Partial file & resume metadata retention TTL (24 hours).
pub const RESUME_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum retained resume sessions per device to cap disk/metadata usage.
pub const MAX_RETAINED_RESUME_SESSIONS: usize = 16;

/// Composite identity preventing cross-peer `transfer_id` collisions or hijacking (V1-04).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompositeTransferKey {
    pub peer_fingerprint: String,
    pub transfer_id: String,
}

impl CompositeTransferKey {
    pub fn new(peer_fingerprint: impl Into<String>, transfer_id: impl Into<String>) -> Self {
        Self {
            peer_fingerprint: peer_fingerprint.into().to_ascii_uppercase(),
            transfer_id: transfer_id.into(),
        }
    }

    /// Stable filesystem-safe filename derived from SHA-256 of `(peer_fp, transfer_id)`.
    pub fn storage_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.peer_fingerprint.as_bytes());
        h.update(b":");
        h.update(self.transfer_id.as_bytes());
        digest_to_hex(&h.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeFileRecord {
    pub file_index: u32,
    pub name: String,
    #[serde(default)]
    pub relative_path: Option<String>,
    pub expected_size: u64,
    pub temp_part_path: PathBuf,
    pub completed: bool,
    #[serde(default)]
    pub saved_path: Option<PathBuf>,
    #[serde(default)]
    pub file_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredConflictPolicy {
    Rename,
    Replace,
    Cancel,
}

impl From<ConflictResolution> for StoredConflictPolicy {
    fn from(r: ConflictResolution) -> Self {
        match r {
            ConflictResolution::Rename => Self::Rename,
            ConflictResolution::Replace => Self::Replace,
            ConflictResolution::Cancel => Self::Cancel,
        }
    }
}

impl From<StoredConflictPolicy> for ConflictResolution {
    fn from(p: StoredConflictPolicy) -> Self {
        match p {
            StoredConflictPolicy::Rename => ConflictResolution::Rename,
            StoredConflictPolicy::Replace => ConflictResolution::Replace,
            StoredConflictPolicy::Cancel => ConflictResolution::Cancel,
        }
    }
}

/// Persisted metadata for an active or interrupted resumable v2 transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeSessionRecord {
    pub transfer_id: String,
    pub peer_fingerprint: String,
    pub manifest_sha256: String,
    /// 256-bit CSPRNG secret hex token — NEVER logged!
    pub resume_token: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub save_dir: PathBuf,
    pub conflict_policy: StoredConflictPolicy,
    pub files: Vec<ResumeFileRecord>,
}

impl ResumeSessionRecord {
    pub fn key(&self) -> CompositeTransferKey {
        CompositeTransferKey::new(&self.peer_fingerprint, &self.transfer_id)
    }

    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix > self.expires_at_unix
    }
}

/// Verified partial-file validation result ready to send in `RESUME_ACCEPT`.
pub struct VerifiedResumeTarget {
    pub record: ResumeSessionRecord,
    pub file_entry: ResumeFileRecord,
    pub resume_offset: u64,
    pub prefix_sha256: String,
    /// Pre-seeded SHA-256 hasher over bytes `[0..resume_offset)` so full-file verification
    /// after appending remaining bytes does not need to re-read the prefix from disk!
    pub prefix_hasher: Sha256,
}

/// RAII lock guard preventing concurrent resume races for the same composite transfer key.
pub struct ResumeLockGuard {
    key: CompositeTransferKey,
    active_locks: Arc<Mutex<HashSet<CompositeTransferKey>>>,
}

impl Drop for ResumeLockGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_locks.lock() {
            guard.remove(&self.key);
        }
    }
}

/// Persistent resume metadata & partial-file lifecycle manager.
#[derive(Clone)]
pub struct ResumeStore {
    meta_dir: PathBuf,
    io_lock: Arc<Mutex<()>>,
    active_locks: Arc<Mutex<HashSet<CompositeTransferKey>>>,
}

impl ResumeStore {
    pub fn new(meta_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&meta_dir);
        let _ = apply_owner_only_acl(&meta_dir);
        let store = Self {
            meta_dir,
            io_lock: Arc::new(Mutex::new(())),
            active_locks: Arc::new(Mutex::new(HashSet::new())),
        };
        store.purge_expired();
        store
    }

    pub fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }

    /// Acquires an exclusive in-process lock for resuming `key`.
    /// Rejects concurrent resume attempts with `E5004 (RESUME_IN_PROGRESS)`.
    pub fn acquire_resume_lock(&self, key: &CompositeTransferKey) -> Result<ResumeLockGuard, FerrashError> {
        let mut guard = self.active_locks.lock().map_err(|_| {
            FerrashError::new(ErrorCode::StorageIoError, "Resume lock poisoned")
        })?;
        if guard.contains(key) {
            return Err(FerrashError::new(
                ErrorCode::ResumeInProgress,
                "A resume operation is already in progress for this transfer.",
            ));
        }
        guard.insert(key.clone());
        Ok(ResumeLockGuard {
            key: key.clone(),
            active_locks: self.active_locks.clone(),
        })
    }

    /// Creates and persists a new resumable session with a 256-bit CSPRNG token.
    pub fn create_session(
        &self,
        key: &CompositeTransferKey,
        manifest_sha256: String,
        save_dir: PathBuf,
        conflict_policy: ConflictResolution,
        files: &[FileEntryV2],
        part_paths: &[PathBuf],
    ) -> Result<ResumeSessionRecord, FerrashError> {
        self.create_session_with_ttl(
            key,
            manifest_sha256,
            save_dir,
            conflict_policy,
            files,
            part_paths,
            RESUME_TTL_SECS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session_with_ttl(
        &self,
        key: &CompositeTransferKey,
        manifest_sha256: String,
        save_dir: PathBuf,
        conflict_policy: ConflictResolution,
        files: &[FileEntryV2],
        part_paths: &[PathBuf],
        ttl_secs: u64,
    ) -> Result<ResumeSessionRecord, FerrashError> {
        if files.len() != part_paths.len() {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                "Mismatch between files and part_paths count",
            ));
        }
        let _guard = self.io_lock.lock().map_err(|_| {
            FerrashError::new(ErrorCode::StorageIoError, "Resume store lock poisoned")
        })?;

        self.purge_expired_locked(now_unix_secs());
        self.enforce_session_cap_locked();

        let now = now_unix_secs();
        let record = ResumeSessionRecord {
            transfer_id: key.transfer_id.clone(),
            peer_fingerprint: key.peer_fingerprint.clone(),
            manifest_sha256: manifest_sha256.to_ascii_lowercase(),
            resume_token: generate_csprng_hex_256(),
            created_at_unix: now,
            expires_at_unix: now.saturating_add(ttl_secs),
            save_dir,
            conflict_policy: conflict_policy.into(),
            files: files
                .iter()
                .zip(part_paths.iter())
                .map(|(f, p)| ResumeFileRecord {
                    file_index: f.index,
                    name: f.name.clone(),
                    relative_path: f.relative_path.clone(),
                    expected_size: f.size_bytes,
                    temp_part_path: p.clone(),
                    completed: false,
                    saved_path: None,
                    file_sha256: None,
                })
                .collect(),
        };

        self.save_record_locked(&record)?;
        Ok(record)
    }

    pub fn load_session(&self, key: &CompositeTransferKey) -> Option<ResumeSessionRecord> {
        let _guard = self.io_lock.lock().ok()?;
        let path = self.record_path(key);
        let raw = std::fs::read_to_string(path).ok()?;
        let rec: ResumeSessionRecord = serde_json::from_str(&raw).ok()?;
        if !validate_loaded_resume_record(&rec, Some(key)) {
            return None;
        }
        Some(rec)
    }

    /// Validates an incoming `RESUME_REQUEST` against authenticated peer, revocation state,
    /// constant-time token match, expiry, manifest digest, and real SHA-256 of existing `.part` prefix.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_hash_partial(
        &self,
        key: &CompositeTransferKey,
        presented_token: &str,
        manifest_sha256: &str,
        file_index: u32,
        expected_size: u64,
        peer_is_revoked: bool,
    ) -> Result<VerifiedResumeTarget, FerrashError> {
        self.validate_and_hash_partial_inner(
            key,
            presented_token,
            manifest_sha256,
            file_index,
            expected_size,
            peer_is_revoked,
            None,
        )
    }

    /// Validates resume metadata & `.part` integrity while binding BOTH `record.save_dir` and
    /// `temp_part_path` strictly inside the user's currently configured `approved_receive_root` (R7).
    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_hash_partial_in_root(
        &self,
        key: &CompositeTransferKey,
        presented_token: &str,
        manifest_sha256: &str,
        file_index: u32,
        expected_size: u64,
        peer_is_revoked: bool,
        approved_receive_root: &Path,
    ) -> Result<VerifiedResumeTarget, FerrashError> {
        self.validate_and_hash_partial_inner(
            key,
            presented_token,
            manifest_sha256,
            file_index,
            expected_size,
            peer_is_revoked,
            Some(approved_receive_root),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_and_hash_partial_inner(
        &self,
        key: &CompositeTransferKey,
        presented_token: &str,
        manifest_sha256: &str,
        file_index: u32,
        expected_size: u64,
        peer_is_revoked: bool,
        approved_receive_root: Option<&Path>,
    ) -> Result<VerifiedResumeTarget, FerrashError> {
        if peer_is_revoked {
            self.invalidate_peer(&key.peer_fingerprint);
            return Err(FerrashError::new(
                ErrorCode::TrustRevoked,
                "Peer trust has been revoked; resume denied.",
            ));
        }

        let record = self.load_session(key).ok_or_else(|| {
            FerrashError::new(
                ErrorCode::ResumeTokenInvalid,
                "No valid resumable transfer exists for this peer and transfer ID.",
            )
        })?;

        if !record
            .peer_fingerprint
            .eq_ignore_ascii_case(&key.peer_fingerprint)
        {
            return Err(FerrashError::new(
                ErrorCode::ResumeTokenInvalid,
                "Resume token does not belong to authenticated peer.",
            ));
        }

        if !constant_time_eq(record.resume_token.as_bytes(), presented_token.as_bytes()) {
            return Err(FerrashError::new(
                ErrorCode::ResumeTokenInvalid,
                "Invalid resume token.",
            ));
        }

        if record.is_expired_at(now_unix_secs()) {
            self.discard_session(key, true);
            return Err(FerrashError::new(
                ErrorCode::ResumeExpired,
                "Resume session has expired.",
            ));
        }

        if !record.manifest_sha256.eq_ignore_ascii_case(manifest_sha256) {
            return Err(FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                "Manifest digest does not match stored transfer.",
            ));
        }

        let file_entry = record
            .files
            .iter()
            .find(|f| f.file_index == file_index)
            .cloned()
            .ok_or_else(|| {
                FerrashError::new(
                    ErrorCode::ResumeManifestMismatch,
                    format!("Unknown file_index {file_index} in resume request."),
                )
            })?;

        // Bind `record.save_dir` and `temp_part_path` to the user's currently configured receive root (R7).
        if let Some(approved_root) = approved_receive_root {
            if !is_dir_contained_in_approved_root(approved_root, &record.save_dir)
                || !validate_resume_part_path(approved_root, &file_entry.temp_part_path)
            {
                return Err(FerrashError::new(
                    ErrorCode::ResumeManifestMismatch,
                    "Persisted resume record escapes configured receive folder.",
                ));
            }
        }

        // Re-verify persisted path containment invariants right before touching `.part` on disk (F10).
        if !validate_resume_part_path(&record.save_dir, &file_entry.temp_part_path) {
            return Err(FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                "Persisted resume record failed path containment validation.",
            ));
        }

        if file_entry.expected_size != expected_size {
            return Err(FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                "Declared file size does not match stored transfer metadata.",
            ));
        }

        if file_entry.completed {
            return Err(FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                "Requested file is already completed and committed.",
            ));
        }

        let part_path = &file_entry.temp_part_path;
        if !part_path.exists() || is_reparse_point_or_symlink(part_path) {
            return Err(FerrashError::new(
                ErrorCode::ResumePrefixMismatch,
                "Partial file is missing or unsafe on disk.",
            ));
        }

        let meta = std::fs::metadata(part_path).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot stat partial file: {e}"))
        })?;
        let partial_len = meta.len();
        if partial_len == 0 || partial_len > expected_size {
            return Err(FerrashError::new(
                ErrorCode::ResumePrefixMismatch,
                format!(
                    "Partial file length {partial_len} is invalid for expected size {expected_size}."
                ),
            ));
        }

        // Compute real SHA-256 over [0..partial_len) in streaming 64 KiB blocks.
        let mut f = std::fs::File::open(part_path).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot open partial file: {e}"))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut hashed: u64 = 0;
        while hashed < partial_len {
            let to_read = ((partial_len - hashed) as usize).min(buf.len());
            let n = f.read(&mut buf[..to_read]).map_err(|e| {
                FerrashError::new(ErrorCode::StorageIoError, format!("Partial read error: {e}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            hashed += n as u64;
        }
        if hashed != partial_len {
            return Err(FerrashError::new(
                ErrorCode::ResumePrefixMismatch,
                "Partial file truncated during prefix hashing.",
            ));
        }

        let prefix_sha256 = digest_to_hex(&hasher.clone().finalize());

        Ok(VerifiedResumeTarget {
            record,
            file_entry,
            resume_offset: partial_len,
            prefix_sha256,
            prefix_hasher: hasher,
        })
    }

    /// Marks one file in a resumable session as verified and committed.
    pub fn mark_file_completed(
        &self,
        key: &CompositeTransferKey,
        file_index: u32,
        saved_path: PathBuf,
        file_sha256: String,
    ) -> Result<Option<ResumeSessionRecord>, FerrashError> {
        let _guard = self.io_lock.lock().map_err(|_| {
            FerrashError::new(ErrorCode::StorageIoError, "Resume store lock poisoned")
        })?;
        let path = self.record_path(key);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Ok(None);
        };
        let Ok(mut record) = serde_json::from_str::<ResumeSessionRecord>(&raw) else {
            return Ok(None);
        };
        if let Some(entry) = record.files.iter_mut().find(|f| f.file_index == file_index) {
            entry.completed = true;
            entry.saved_path = Some(saved_path);
            entry.file_sha256 = Some(file_sha256.to_ascii_lowercase());
        }
        self.save_record_locked(&record)?;
        Ok(Some(record))
    }

    /// Discards metadata for `key` and safely deletes only verified `.ferrash-*.part` files inside `save_dir` (F10).
    pub fn discard_session(&self, key: &CompositeTransferKey, delete_part_files: bool) {
        let Ok(_guard) = self.io_lock.lock() else {
            return;
        };
        let path = self.record_path(key);
        if delete_part_files {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(rec) = serde_json::from_str::<ResumeSessionRecord>(&raw) {
                    for f in &rec.files {
                        if !f.completed {
                            safe_delete_temp_part(&rec.save_dir, &f.temp_part_path);
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_file(path);
    }

    /// Removes all resume sessions and safely deletes verified `.ferrash-*.part` files belonging to a revoked peer (F10).
    pub fn invalidate_peer(&self, peer_fingerprint: &str) {
        let Ok(_guard) = self.io_lock.lock() else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&self.meta_dir) else {
            return;
        };
        let mut purged = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(rec) = serde_json::from_str::<ResumeSessionRecord>(&raw) {
                    if rec.peer_fingerprint.eq_ignore_ascii_case(peer_fingerprint) {
                        for f in &rec.files {
                            if !f.completed {
                                safe_delete_temp_part(&rec.save_dir, &f.temp_part_path);
                            }
                        }
                        let _ = std::fs::remove_file(&p);
                        purged += 1;
                    }
                }
            }
        }
        if purged > 0 {
            log_security_or_net(
                "ResumeStore",
                "peer_sessions_purged",
                &[("count", &purged.to_string())],
            );
        }
    }

    /// Purges all expired resume sessions and their orphaned `.part` files.
    pub fn purge_expired(&self) {
        if let Ok(_guard) = self.io_lock.lock() {
            self.purge_expired_locked(now_unix_secs());
        }
    }

    fn purge_expired_locked(&self, now: u64) {
        let Ok(entries) = std::fs::read_dir(&self.meta_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&p) else {
                let _ = std::fs::remove_file(&p);
                continue;
            };
            match serde_json::from_str::<ResumeSessionRecord>(&raw) {
                Ok(rec) if rec.is_expired_at(now) => {
                    for f in &rec.files {
                        if !f.completed {
                            safe_delete_temp_part(&rec.save_dir, &f.temp_part_path);
                        }
                    }
                    let _ = std::fs::remove_file(&p);
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&p);
                }
                _ => {}
            }
        }
    }

    fn enforce_session_cap_locked(&self) {
        let Ok(entries) = std::fs::read_dir(&self.meta_dir) else {
            return;
        };
        let mut sessions: Vec<(u64, PathBuf, ResumeSessionRecord)> = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(rec) = serde_json::from_str::<ResumeSessionRecord>(&raw) {
                    sessions.push((rec.created_at_unix, p, rec));
                }
            }
        }
        if sessions.len() < MAX_RETAINED_RESUME_SESSIONS {
            return;
        }
        sessions.sort_by_key(|(ts, _, _)| *ts);
        let to_evict = sessions.len() - MAX_RETAINED_RESUME_SESSIONS + 1;
        for (_, p, rec) in sessions.into_iter().take(to_evict) {
            for f in &rec.files {
                if !f.completed {
                    safe_delete_temp_part(&rec.save_dir, &f.temp_part_path);
                }
            }
            let _ = std::fs::remove_file(p);
        }
    }

    fn record_path(&self, key: &CompositeTransferKey) -> PathBuf {
        self.meta_dir.join(format!("{}.json", key.storage_id()))
    }

    fn save_record_locked(&self, record: &ResumeSessionRecord) -> Result<(), FerrashError> {
        std::fs::create_dir_all(&self.meta_dir).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot create resume dir: {e}"))
        })?;
        let target = self.record_path(&record.key());
        let tmp = target.with_extension("json.tmp");
        let bytes = serde_json::to_vec(record)
            .map_err(|e| FerrashError::new(ErrorCode::StorageIoError, e.to_string()))?;
        std::fs::write(&tmp, bytes).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot write resume tmp: {e}"))
        })?;
        let _ = apply_owner_only_acl(&tmp);
        atomic_commit_file(&tmp, &target, true).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot commit resume meta: {e}"))
        })?;
        let _ = apply_owner_only_acl(&target);
        Ok(())
    }

    /// Lists all unexpired receiver-side resume sessions currently stored on disk.
    pub fn list_sessions(&self) -> Vec<ResumeSessionRecord> {
        let Ok(_guard) = self.io_lock.lock() else {
            return Vec::new();
        };
        let now = now_unix_secs();
        let Ok(entries) = std::fs::read_dir(&self.meta_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("outbound_resumes.json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(rec) = serde_json::from_str::<ResumeSessionRecord>(&raw) {
                    if !rec.is_expired_at(now) && validate_loaded_resume_record(&rec, None) {
                        out.push(rec);
                    }
                }
            }
        }
        out
    }
}

/// Persisted lifecycle state for an outbound (sender-side) resumable transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundResumeStatus {
    Transferring,
    Paused,
    Interrupted,
    Resuming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedOutboundFile {
    pub file_index: u32,
    pub path: PathBuf,
    pub name: String,
    #[serde(default)]
    pub relative_path: Option<String>,
    pub expected_size: u64,
    #[serde(default)]
    pub completed: bool,
}

/// Crash-safe persisted metadata allowing a sender to resume an interrupted transfer even after
/// the application is closed, crashes, or the peer reconnects on a new LAN IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedOutboundResume {
    pub transfer_id: String,
    /// 256-bit CSPRNG token received in `TRANSFER_DECISION` — stored owner-only, NEVER logged.
    pub resume_token: String,
    pub manifest_sha256: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub target_ip: String,
    #[serde(default)]
    pub candidate_ips: Vec<String>,
    pub target_port: u16,
    pub target_name: String,
    #[serde(default)]
    pub expected_fingerprint: Option<String>,
    pub files: Vec<PersistedOutboundFile>,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub status: OutboundResumeStatus,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl PersistedOutboundResume {
    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix > self.expires_at_unix
    }

    pub fn next_uncompleted_file_index(&self) -> Option<u32> {
        self.files.iter().find(|f| !f.completed).map(|f| f.file_index)
    }

    pub fn summary_name(&self) -> String {
        match self.files.len() {
            0 => "Transfer".to_string(),
            1 => self.files[0].name.clone(),
            n => format!("{} (+{} more)", self.files[0].name, n - 1),
        }
    }
}

/// Crash-safe atomic persistence store for sender-side resumable transfers (`outbound_resumes.json`).
#[derive(Clone)]
pub struct OutboundResumeStore {
    meta_file: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl OutboundResumeStore {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        let _ = apply_owner_only_acl(&dir);
        Self {
            meta_file: dir.join("outbound_resumes.json"),
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Saves or updates an outbound resumable session atomically (temp file + rename + owner-only ACL).
    pub fn upsert(&self, record: PersistedOutboundResume) {
        let Ok(_guard) = self.io_lock.lock() else {
            return;
        };
        let now = now_unix_secs();
        let mut all = self.read_all_locked();
        all.retain(|r| !r.is_expired_at(now) && r.transfer_id != record.transfer_id);
        all.push(record);
        if all.len() > MAX_RETAINED_RESUME_SESSIONS {
            all.sort_by_key(|r| r.updated_at_unix);
            let drop_count = all.len() - MAX_RETAINED_RESUME_SESSIONS;
            all.drain(0..drop_count);
        }
        let _ = self.write_all_locked(&all);
    }

    /// Updates transferred bytes, completed file flag, status, and last error without per-chunk writes.
    pub fn update_state(
        &self,
        transfer_id: &str,
        transferred_bytes: u64,
        completed_file_index: Option<u32>,
        status: OutboundResumeStatus,
        last_error: Option<String>,
    ) {
        let Ok(_guard) = self.io_lock.lock() else {
            return;
        };
        let mut all = self.read_all_locked();
        if let Some(rec) = all.iter_mut().find(|r| r.transfer_id == transfer_id) {
            rec.transferred_bytes = transferred_bytes.max(rec.transferred_bytes).min(rec.total_bytes);
            if let Some(idx) = completed_file_index {
                if let Some(f) = rec.files.iter_mut().find(|f| f.file_index == idx) {
                    f.completed = true;
                }
            }
            rec.status = status;
            rec.updated_at_unix = now_unix_secs();
            rec.last_error = last_error;
            let _ = self.write_all_locked(&all);
        }
    }

    /// Loads one persisted outbound resume session by `transfer_id`.
    pub fn get(&self, transfer_id: &str) -> Option<PersistedOutboundResume> {
        let Ok(_guard) = self.io_lock.lock() else {
            return None;
        };
        let now = now_unix_secs();
        self.read_all_locked()
            .into_iter()
            .find(|r| r.transfer_id == transfer_id && !r.is_expired_at(now))
    }

    /// Removes a session cleanly upon completion, user cancel, or retry-from-beginning.
    pub fn remove(&self, transfer_id: &str) {
        let Ok(_guard) = self.io_lock.lock() else {
            return;
        };
        let mut all = self.read_all_locked();
        let before = all.len();
        all.retain(|r| r.transfer_id != transfer_id);
        if all.len() != before {
            let _ = self.write_all_locked(&all);
        }
    }

    /// Crash-recovery loader called on startup: purges expired sessions and marks any in-flight
    /// `Transferring` / `Resuming` entries from an unclean shutdown as `Interrupted` so the user
    /// can immediately Resume, Retry from beginning, or Cancel.
    pub fn load_recovered_sessions(&self) -> Vec<PersistedOutboundResume> {
        let Ok(_guard) = self.io_lock.lock() else {
            return Vec::new();
        };
        let now = now_unix_secs();
        let mut all = self.read_all_locked();
        let mut dirty = false;
        let orig_len = all.len();
        all.retain(|r| !r.is_expired_at(now));
        if all.len() != orig_len {
            dirty = true;
        }
        for rec in &mut all {
            if matches!(rec.status, OutboundResumeStatus::Transferring | OutboundResumeStatus::Resuming) {
                rec.status = OutboundResumeStatus::Interrupted;
                rec.updated_at_unix = now;
                dirty = true;
            }
        }
        if dirty {
            let _ = self.write_all_locked(&all);
        }
        all
    }

    fn read_all_locked(&self) -> Vec<PersistedOutboundResume> {
        let Ok(raw) = std::fs::read_to_string(&self.meta_file) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<PersistedOutboundResume>>(&raw)
            .unwrap_or_default()
            .into_iter()
            .filter(validate_loaded_outbound_resume)
            .collect()
    }

    fn write_all_locked(&self, records: &[PersistedOutboundResume]) -> Result<(), FerrashError> {
        if let Some(parent) = self.meta_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = self.meta_file.with_extension("json.tmp");
        let bytes = serde_json::to_vec(records)
            .map_err(|e| FerrashError::new(ErrorCode::StorageIoError, e.to_string()))?;
        std::fs::write(&tmp, bytes).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot write outbound resume tmp: {e}"))
        })?;
        let _ = apply_owner_only_acl(&tmp);
        atomic_commit_file(&tmp, &self.meta_file, true).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            FerrashError::new(ErrorCode::StorageIoError, format!("Cannot commit outbound resume meta: {e}"))
        })?;
        let _ = apply_owner_only_acl(&self.meta_file);
        Ok(())
    }
}

/// Computes SHA-256 of the first `prefix_len` bytes of `source_path` on the sender side.
pub fn compute_file_prefix_sha256(source_path: &Path, prefix_len: u64) -> Result<(String, Sha256), FerrashError> {
    let mut f = std::fs::File::open(source_path).map_err(|e| {
        FerrashError::new(ErrorCode::StorageIoError, format!("Cannot open source file: {e}"))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = prefix_len;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..to_read]).map_err(|e| {
            FerrashError::new(ErrorCode::StorageIoError, format!("Source prefix read error: {e}"))
        })?;
        if n == 0 {
            return Err(FerrashError::new(
                ErrorCode::ResumePrefixMismatch,
                "Source file shorter than resume_offset",
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let hex = digest_to_hex(&hasher.clone().finalize());
    Ok((hex, hasher))
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verifies that `candidate_dir` is canonically equal to or contained within `approved_root`
/// without traversing any symlink or Windows NTFS reparse point (R7).
pub fn is_dir_contained_in_approved_root(approved_root: &Path, candidate_dir: &Path) -> bool {
    if !approved_root.is_absolute() || !candidate_dir.is_absolute() {
        return false;
    }
    if is_reparse_point_or_symlink(approved_root) || is_reparse_point_or_symlink(candidate_dir) {
        return false;
    }
    let Ok(canon_root) = std::fs::canonicalize(approved_root) else {
        return false;
    };
    let Ok(canon_candidate) = std::fs::canonicalize(candidate_dir) else {
        return false;
    };
    if !canon_candidate.starts_with(&canon_root) {
        return false;
    }
    if let Ok(rel) = canon_candidate.strip_prefix(&canon_root) {
        let mut cursor = canon_root;
        for comp in rel.components() {
            cursor.push(comp.as_os_str());
            if is_reparse_point_or_symlink(&cursor) {
                return false;
            }
        }
    }
    true
}

/// Validates that a `.part` path in a persisted resume record is strictly contained within
/// `save_dir`, matches the reserved `.ferrash-*.part` naming convention, and is not a symlink
/// or junction (F10).
pub fn validate_resume_part_path(save_dir: &Path, part_path: &Path) -> bool {
    if !save_dir.is_absolute() || !part_path.is_absolute() {
        return false;
    }
    if is_reparse_point_or_symlink(save_dir) || is_reparse_point_or_symlink(part_path) {
        return false;
    }
    let Some(file_name) = part_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !is_reserved_ferrash_temp_name(file_name) {
        return false;
    }
    if verify_parent_contained_no_reparse(save_dir, part_path).is_err() {
        return false;
    }
    if part_path.exists() {
        let Ok(meta) = std::fs::symlink_metadata(part_path) else {
            return false;
        };
        if !meta.file_type().is_file() {
            return false;
        }
        let Ok(canon_root) = std::fs::canonicalize(save_dir) else {
            return false;
        };
        let Ok(canon_part) = std::fs::canonicalize(part_path) else {
            return false;
        };
        if !canon_part.starts_with(&canon_root) {
            return false;
        }
    }
    true
}

/// Re-validates a deserialized receiver-side resume record loaded from disk before trusting
/// any of its fields (F10). Rejects tampered paths, invalid sizes, malformed digests/tokens,
/// and mismatched keys.
pub fn validate_loaded_resume_record(
    rec: &ResumeSessionRecord,
    expected_key: Option<&CompositeTransferKey>,
) -> bool {
    if validate_device_id(&rec.transfer_id).is_err() {
        return false;
    }
    if rec.peer_fingerprint.is_empty() || rec.peer_fingerprint.len() > 128 {
        return false;
    }
    if let Some(k) = expected_key {
        if rec.transfer_id != k.transfer_id
            || !rec.peer_fingerprint.eq_ignore_ascii_case(&k.peer_fingerprint)
        {
            return false;
        }
    }
    if validate_sha256_hex(&rec.manifest_sha256).is_err() {
        return false;
    }
    if rec.resume_token.len() != 64
        || !rec.resume_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    if rec.created_at_unix > rec.expires_at_unix {
        return false;
    }
    if !rec.save_dir.is_absolute() || is_reparse_point_or_symlink(&rec.save_dir) {
        return false;
    }
    if rec.files.is_empty() || rec.files.len() > MAX_FILES_PER_TRANSFER_V2 {
        return false;
    }
    let mut seen_indices = HashSet::with_capacity(rec.files.len());
    let mut total_size: u64 = 0;
    for f in &rec.files {
        if !seen_indices.insert(f.file_index) {
            return false;
        }
        if validate_file_name(&f.name).is_err() {
            return false;
        }
        if let Some(rel) = f.relative_path.as_deref() {
            if validate_relative_path(rel).is_err() {
                return false;
            }
        }
        if f.expected_size > MAX_FILE_SIZE_BYTES {
            return false;
        }
        total_size = match total_size.checked_add(f.expected_size) {
            Some(v) => v,
            None => return false,
        };
        if !validate_resume_part_path(&rec.save_dir, &f.temp_part_path) {
            return false;
        }
    }
    true
}

/// Re-validates a deserialized sender-side outbound resume record loaded from disk (F10).
pub fn validate_loaded_outbound_resume(rec: &PersistedOutboundResume) -> bool {
    if validate_device_id(&rec.transfer_id).is_err() {
        return false;
    }
    if validate_sha256_hex(&rec.manifest_sha256).is_err() {
        return false;
    }
    if rec.resume_token.len() != 64
        || !rec.resume_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    if rec.target_port == 0 || rec.target_ip.trim().is_empty() {
        return false;
    }
    if rec.created_at_unix > rec.expires_at_unix {
        return false;
    }
    if rec.files.is_empty() || rec.files.len() > MAX_FILES_PER_TRANSFER_V2 {
        return false;
    }
    let mut seen_indices = HashSet::with_capacity(rec.files.len());
    let mut total_size: u64 = 0;
    for f in &rec.files {
        if !seen_indices.insert(f.file_index) {
            return false;
        }
        if validate_file_name(&f.name).is_err() {
            return false;
        }
        if let Some(rel) = f.relative_path.as_deref() {
            if validate_relative_path(rel).is_err() {
                return false;
            }
        }
        if f.expected_size > MAX_FILE_SIZE_BYTES {
            return false;
        }
        total_size = match total_size.checked_add(f.expected_size) {
            Some(v) => v,
            None => return false,
        };
    }
    rec.total_bytes == total_size && rec.transferred_bytes <= total_size
}

/// Deletes a `.ferrash-*.part` file ONLY after proving it is a regular file strictly inside
/// `save_dir` and not a symlink/junction (F10). Never deletes arbitrary user files.
pub fn safe_delete_temp_part(save_dir: &Path, part_path: &Path) {
    if !validate_resume_part_path(save_dir, part_path) {
        log_security_or_net(
            "ResumeStore",
            "refused_unsafe_part_delete",
            &[("reason", "path_validation_failed")],
        );
        return;
    }
    if part_path.exists() && !is_reparse_point_or_symlink(part_path) {
        let _ = std::fs::remove_file(part_path);
    }
}
