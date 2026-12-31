# Changelog

All notable changes to Ferrash are documented in this file.

## [Unreleased]

### Added
- **In-app Android QR Camera Scanner:** Added an in-app QR pairing scanner (`CameraX 1.4.0` + `ZXing 3.5.3`) with `android.permission.CAMERA` and optional camera hardware (`android:required="false"`). Pairing is strictly initiated via explicit user action inside the app (in-app QR scan or manual code paste).
- **Windows Large-Folder Auto-Batch & Async Scan:** Added non-blocking background folder scanning, virtualized selected-file list rendering, and automatic sequential batch splitting for selections exceeding `2,000` files (each batch respects the Protocol v2 per-offer manifest limit and cancels remaining batches on user cancel/failure).

### Security & Hardening
- **R1 (Removed `BROWSABLE` `ferrash://pair` deep link, Android):** Removed the external `ACTION_VIEW` / `BROWSABLE` `ferrash://` intent-filter, leftover `android:launchMode="singleTop"`, and deep-link handlers from `AndroidManifest.xml`, `MainActivity.kt`, and `FerrashAppStateHolder.kt` so external apps or web pages cannot silently trigger pairing or add trusted devices.
- **F1 (Overflow total size v1, Rust & Android):** Enforced checked 64-bit size accumulation and a `1 PiB` (`2^50` bytes) per-file size cap across v1/v2 receivers, protocol validation, storage capacity checks, and UI totals so crafted offers (`2 × 2^63` on Rust, `2 × 2^62` or `Long.MAX_VALUE` on Android) are rejected cleanly before approval without panic or wrap.
- **F2 (Pre-auth DER X.509 time parser panic, Rust):** Rewrote `parse_x509_time_unix` in `src/network/tls.rs` to parse pure ASCII bytes with strict calendar/leap-year validation, eliminating char-boundary panics on multibyte UTCTime/GeneralizedTime inputs and rejecting impossible dates (`Feb 31`, `Apr 31`, `+6` year, `sec > 59`).
- **F3 (Deterministic v2 `.part` path / truncate / symlink-follow, Rust):** Replaced predictable v2 `.part` filenames with CSPRNG UUID names (`.ferrash-<uuid>.part`), rejected `.ferrash-*.part` in incoming manifests on both platforms, opened fresh `.part` files with `create_new(true)` (`O_EXCL`), blocked symlink/reparse traversal on fresh and resumed `.part` opens, and re-validated parent/destination containment immediately before atomic commit.
- **F4 (Unauthenticated v1 approval fingerprint spoofing, Rust & Android):** Removed fallback to untrusted JSON `sender_fingerprint` in v1 approval dialogs so unauthenticated senders always display `"UNVERIFIED"` matching v2.
- **F5 (Paginated manifest entry amplification, Rust & Android):** Rejected `MANIFEST_PAGE` frames immediately on the offending page whenever accumulated entries exceed `offer.total_files`.
- **F6 / R5 (Resource limits & concurrent disk overcommit on v1 and v2 resume, Rust & Android):** Wired `ConnectionLimits` (pending approval cap, active transfer cap, and atomic RAII disk space reservations) into legacy v1 receiving on Rust and into incoming v2 resume on both Rust and Android; resume reservations count only remaining unwritten bytes (`expected_size - resume_offset`) to avoid double-counting already-written `.part` prefixes.
- **F7 / R4 (Android identity storage hardening & recovery):** Made new identity generation and resets strictly fail-closed when `AndroidKeyStore` wrapping fails (`IdentityStorageException.KeystoreUnavailable`); detected coexisting `.enc` + legacy plaintext `.p12` files with a persistent Settings warning and a safe cleanup action that deletes plaintext `.p12` only after `.enc` decrypts and loads cleanly; surfaced recovery reset for failed migrations and guarded **Reset Security Identity** behind an explicit bilingual confirmation dialog.
- **F8 / R11 (mDNS spoofing & candidate-IP poisoning, Rust & Android):** Bounded mDNS discovery channels/queues, capped discovered devices (`64`) and candidate IPs per device (`4`), filtered out non-LAN/loopback/off-link public IP candidates while preserving private LAN and link-local addresses, prevented conflicting mDNS announcements (different service identity OR different IP address, even with an identical service name/fullname) from overwriting fresh (`<= 180s`) `Discovered` entries while allowing legitimate IP recovery after expiry (`> 180s`), fixed Android `discoveredLastSeenMs` read-before-write ordering so `isFresh` reflects the previous timestamp, prevented mDNS from hijacking connected/manual peers or verified fingerprints, and scoped `180s` stale pruning to table-pressure/error conditions so idle healthy LAN peers remain visible.
- **F9 / R6 (Slow-drip pinning & PING loops on v1 and v2, Rust & Android):** Added absolute phase deadlines for v2 idle command sessions (`60s`, not reset by `PING`, capped at `16` pings) and manifest pagination (`30s`), progress-based streaming watchdogs (`16 KiB` per `15s` window) across both v2 and legacy v1 receive paths on Rust and Android, and sender `WINDOW_UPDATE` guards rejecting zero credits, excessive tiny credits, and stalled credit waits.
- **F10 / R7 (Persisted resume record validation & root binding, Rust & Android):** Re-validated loaded inbound/outbound resume JSON records on disk load and prior to `.part` operations, binding Rust `record.save_dir` and `temp_part_path` canonically to the user's currently configured receive folder (`ResumeStore::validate_and_hash_partial_in_root`, with the unrooted `validate_and_hash_partial` removed from the public API) so tampered records cannot redirect commits outside approved storage and are rejected without deleting arbitrary user files.
- **F11 (Kotlin strict JSON parsing):** Added `StrictJson` validator/extractors for Android v1 and v2 control messages rejecting duplicate object keys at any nesting level, 32-bit `Int` wrap (`4294967296`), `> Long.MAX_VALUE` saturation, floats, and stringified numbers/booleans.
- **F12 / R8 (Filename/manifest semantics, full Unicode NFC, SAF cleanup, & platform path prechecks, Rust & Android):** Added `CONIN$`, `CONOUT$`, `COM0`, `LPT0` and non-ASCII whitespace rejections; upgraded Rust collision normalization to full Unicode NFC (`icu_normalizer = "2"`, direct unconditional Cargo dependency already present transitively in `Cargo.lock` via `eframe`) covering non-Latin-1 scripts (Greek, Cyrillic, Vietnamese, Hangul, etc.); replaced the blind `240`-char relative path cap with platform-aware pre-approval path length checks (Windows `MAX_PATH` UTF-16 including staging `.part` paths; Unix/Android `4000`-byte `PATH_MAX` budget computed against the real destination base path via `TransferDestinationStorage.destinationBasePathByteLength()` plus a `255`-byte UTF-8 per-segment limit) so deep legitimate folders that fit are accepted while oversized filenames/paths are rejected before approval; displayed `relative_path` in approval UI; added empty-created-directory cleanup on failed/cancelled transfers for Android SAF trees matching Rust/Directory storage; replaced `.take(200)` in `AndroidTransferStorage.sanitizeExternalFileName` with code-point-safe truncation.
- **F13 (Pairing URI parser hardening, Rust & Android):** Added `1024`-byte URI cap, rejected duplicate query parameters, ensured Kotlin `PairingPayload.parseUri` never throws `ProtocolException` (always `Result.failure`), fixed strict UTF-8 percent-decoding without non-ASCII truncation, and replaced `InetAddress.getByName` with a pure syntactic IPv4/IPv6 literal validator (no DNS lookups).
- **F14 / R9 (Device name BiDi/zero-width rejection, Rust & Android):** Enforced control, BiDi override/isolate, and zero-width character rejection across peer handshakes, mDNS, pairing, and local device name changes in Settings on both Windows and Android (with bilingual ID/EN error messages).
- **F15 / R10 (v2 session field verification & cleanup, Rust & Android):** Enforced monotonic `msg_id` on both server and client sides on Rust and Android, verified `SESSION_ACK.in_reply_to == SESSION_HELLO.msg_id` and compatible optional `RESUME_STATUS.in_reply_to == RESUME_ACCEPT.msg_id` (without breaking older peers omitting the field), restricted Rust `handle_incoming_handshake` to `#[cfg(test)]` (removed from public API) while never propagating untrusted JSON fingerprints, and wired `MAX_JSON_CONTROL_BYTES` into `MsgType::max_payload_len`.
- **F16 / R2 (Cross-platform fail-closed storage & Unix `statvfs`, Rust):** Kept non-Windows `dpapi_protect` / `dpapi_unprotect` fail-closed (scoped to identity persistence) while implementing real Unix `available_disk_space` via `libc::statvfs` (`f_bavail * f_frsize` with checked arithmetic and fail-closed error handling) by adding `libc = "0.2"` under `[target.'cfg(unix)'.dependencies]` (compiled on Unix targets only).
- **F17 / R12 (Documentation & TLS resumption alignment):** Synchronized `README.md`, `BENCHMARKS.md`, `PROTOCOL.md`, `docs/ARCHITECTURE.md`, and all `PROTOCOL.md` section references in Rust/Kotlin code comments (`§1`–`§7`); added explicit post-handshake TLS session invalidation and minimal 1s cache timeout on Android.
- **F18 / R13 (Dependencies & transitive advisory status):** Direct Cargo additions in `Cargo.toml` are `icu_normalizer = "2"` (unconditional, previously transitive via `eframe`) and `libc = "0.2"` (`cfg(unix)` only). Updated Linux/D-Bus transitive lockfile entries (`zbus 5.19.1 -> 5.19.2`, `zbus_macros`, `zvariant`, `zvariant_utils`); remaining advisories (`quick-xml 0.30.0`, `zbus 4.4.0`, `zvariant 4.2.0`) originate from the Linux-only `eframe 0.31.1 -> accesskit_unix` dependency graph and require a separate `eframe`/`egui` major upgrade.

## [2.1.1] — Performance & Idle CPU Fixes

### Fixed
- **128 KiB Chunk Size Negotiation (Windows & Android)**: Added `PREFERRED_CHUNK_BYTES = 128 * 1024` in both Rust (`src/network/protocol_v2.rs`) and Kotlin (`FerrashProtocolV2.kt`) and updated `preferred_chunk_bytes` across connection, transfer, and resume paths so peers negotiate 128 KiB chunks instead of staying capped at 64 KiB (while remaining backward compatible with 64 KiB peers via `min(client_pref, server_pref)`).
- **Windows Idle GUI CPU Usage**: Bounded the Overview scanning spinner in `src/app.rs` to a 4-second deadline (`scan_spinner_until`) with a single `ctx.request_repaint_after(...)` wake-up instead of continuously repainting while background mDNS browsing stays active.

## [2.1.0] — Resume Transfer, Smart Diagnostics & Quiet Precision UI

### Added
- **Interactive Resume Transfer (Windows & Android)**:
  - Persistent outbound resume records (`OutboundResumeStore` on Windows and Android) survive network drops and full application restarts.
  - Pre-resume validation verifies source file existence, size, modification timestamp, partial file integrity, and cryptographic SHA-256 prefix matching before continuing from the last valid offset.
  - Dedicated `Resume`, `Retry from beginning`, and `Cancel` actions for interrupted transfers on both platforms, plus manual `Pause` (`TRANSFER_CANCEL` with `keep_partial_for_resume = true`) on Android.
- **Smart Connection Diagnostics (Windows & Android)**:
  - Replaces generic *"Device unreachable"* errors with structured per-stage diagnostics across Discovery, Address Resolution, TCP Connection, TLS Handshake, Application Handshake, and Transfer Initialization.
  - Stable machine-readable error codes (`DIAG_*`), clear user explanations, suggested recovery actions, expandable non-sensitive technical details, and a read-only **Run Diagnostics** probe.
  - IPv4/IPv6 candidate selection with bounded timeouts and automatic fallback from unreachable IPv6 candidates to valid IPv4 addresses.
- **Quiet Precision UI Redesign (Windows & Android)**:
  - Cohesive dark and light design systems across Rust (`egui`/`eframe`) and Android (Jetpack Compose / Material 3) with aligned layout spacing, clearer transfer cards, status badges, and consistent iconography.
- **Minimal Instant Android Transfer Notification**:
  - Compact and expanded custom transfer notification layouts displaying file progress, transferred MB, speed, ETA, and inline `Pause` / `Resume` / `Cancel` actions.
  - Immediate background foreground-service notification transition when leaving the app during an active transfer.
- **Reproducible Benchmarks & Consolidated Documentation**:
  - Multi-run reproducible benchmark harnesses for Windows (`tests/v2_loopback_bench.rs`) and Android (`TransferBenchmarkTest.kt`) documented in [BENCHMARKS.md](BENCHMARKS.md).
  - Consolidated [PROTOCOL.md](PROTOCOL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [CONTRIBUTING.md](CONTRIBUTING.md).

### Fixed
- **Misleading TLS 1.3 error classification**: Fixed Android and Windows diagnostics misclassifying `TCP_TIMEOUT`, `ECONNREFUSED`, `ECONNRESET`, or TLS connection aborts as *"TLS 1.3 unsupported"* (`TLS_CONFIG_UNSUPPORTED`); socket/network errors now report their actual stage and OS error.
- **Paused transfer cleanup**: Preserved partial `.part` files and outbound resume records when a user pauses a transfer rather than deleting them as a permanent cancellation.
- **Android notification responsiveness**: Eliminated delayed notification appearance when backgrounding Ferrash mid-transfer by dispatching foreground notification updates on `onPause()` / `onStop()` and throttled progress ticks.
- **Windows Send view layout**: Removed duplicate file-picker buttons and aligned theme selector and transfer controls.
- **CI workflow**: Updated deprecated `actions/setup-java@v4` to `actions/setup-java@v5` in `.github/workflows/release.yml`.

## [2.0.0] — Protocol v2 Migration (Windows & Android)

### Added
- **Ferrash Protocol v2 (`ferrash/2`)**: Fixed 16-byte binary framing with strict pre-allocation header validation, unambiguous TLS 1.3 ALPN negotiation (`["ferrash/2", "ferrash/1"]`), and isolated legacy v1 coexistence on port `53317`.
- **Paginated Manifests**: `MANIFEST_PAGE` support up to `2,000` files (`64 KiB` per page, `2 MiB` max manifest) with canonical `manifest_sha256` and batch `transfer_sha256` verification.
- **Resumable File Transfers**: Complete 5-message authenticated resume protocol (`RESUME_REQUEST`, `RESUME_ACCEPT`, `RESUME_REJECT`, `RESUME_STATUS`, `RESUME_COMPLETE`) with 256-bit CSPRNG resume tokens, constant-time validation, persisted receiver resume store (`24h` TTL, max `16` sessions), exclusive per-transfer resume locking (`E5004`), real SHA-256 prefix verification over `.part` files (`E5007`), and immediate peer revocation invalidation (`E2004`).
- **Configurable Chunk Size & Credit-Based Flow Control**: Chunk negotiation in `64 KiB ..= 256 KiB` (default `64 KiB`) with `WINDOW_UPDATE` backpressure (`2 MiB` initial / `4 MiB` max window) and coalesced single-write framing.
- **Explicit 17-State Lifecycle Machine & Structured Error Codes**: Enforced state transitions (`TransferStateMachine`) and cross-platform structured error codes (`E1001..E5007`).
- **Platform Private Key Encryption at Rest**:
  - Windows: DPAPI (`CryptProtectData`, user-scoped) + owner-only NTFS ACL (`identity_key.dpapi`) with verified one-time migration from `identity_key.der`.
  - Android: Android Keystore AES-256-GCM wrapping (`ferrash_identity.p12.enc`) with verified one-time migration from `ferrash_identity.p12`.
- **Dual-Stack IPv4/IPv6 Networking & Discovery**: Dual-stack TCP listeners (`[::]` with `IPV6_V6ONLY = false` + IPv4 fallback), IPv4/IPv6 mDNS address selection (including API 34+ `ServiceInfoCallback` on Android), and mDNS TXT `pv=2.0,1.0` and `ready=1|0` hints.
- **Resource & DoS Protections**: Explicit connection (`16`), TLS handshake (`8`), per-IP (`4`), pending-approval (`8`), and active-transfer (`1..=8`) limits, plus disk space pre-checks (`E4001`).

### Fixed
- **V1-01**: Fixed manifest overflow when sending hundreds of files with realistic or nested paths via paginated `MANIFEST_PAGE` frames.
- **V1-02**: Fixed Android receiver flattening Windows→Android folder transfers; `relative_path` subfolders are now preserved across `MediaStore.Downloads`, SAF trees, and directory storage.
- **V1-03**: Fixed late/incomplete `relative_path` validation; all filenames, subpath segments, and canonical containment checks now run before approval and before any filesystem writes on both platforms.
- **V1-04**: Fixed sender-chosen `transfer_id` collisions by keying active transfers, cancellation handles, and resume sessions on composite `(authenticated_peer_fingerprint, transfer_id)` and rejecting active duplicates (`E3005`).
- **V1-05**: Fixed unbounded incoming TCP connections and spawned tasks on both Windows and Android listeners.
- **V1-06**: Fixed Windows Auto Accept and paused-state rejections stalling when the GUI window is minimized/inactive by evaluating `ReceivePolicy` directly in the background Tokio receiver service.
- **V1-07**: Fixed abrupt TLS stream drops on rejection/cancellation/completion by performing bounded graceful TLS `close_notify` shutdown on all exit paths.
- **V1-08**: Fixed Android receiver not detecting sender cancellation or early disconnect while waiting on user approval.
- **V1-09**: Added direct `MediaStore.Downloads` (`IS_PENDING = 1 -> 0`) streaming on Android for non-resumable default-Downloads transfers while preserving `.part` staging in `noBackupFilesDir` for SAF trees and resumable transfers.
- **V1-10**: Eliminated separate header/chunk TLS writes, enabled `TCP_NODELAY` on Windows sockets, added `256 KiB` buffered file I/O, and reused single chunk buffers without per-chunk heap allocations.
- **V1-11**: Hardened key storage (DPAPI + NTFS ACL on Windows; Android Keystore wrapping on Android), added atomic `MoveFileExW` commit on Windows, and blocked symlink/junction traversal inside destination subdirectories.
- **V1-12**: Added strict X.509 `notBefore` / `notAfter` certificate validity enforcement (`E2005`) on both Windows and Android TLS verifiers and standardized 5-year generated certificate lifetimes.
- **V1-13**: Upgraded IPv4-only listeners and discovery to dual-stack IPv4/IPv6 with `ready` availability hints and Android API 34+ NSD callbacks.
- **V1-14**: Validated `file_index` and `transfer_id` on `FileDone` / `FileVerified` and introduced structured error codes `E1001..E5007`.
- **V1-15**: Aligned Unicode code-point filename length limits (`<= 200` scalars) across Rust and Kotlin, blocked Unicode BiDi/zero-width spoofing characters (`U+202E`, `U+200B`, etc.), enforced max folder recursion depth (`20`), and sanitized Android folder file names consistently.

### Breaking / Compatibility Notes
- **Wire format**: Protocol v2 (`ferrash/2`) uses a 16-byte header incompatible with v1's 5-byte header. Legacy v1.0–v1.2 peers remain supported via ALPN fallback (`ferrash/1` / empty ALPN).
- **Certificate validity**: Peers presenting expired or future-dated certificates are now rejected during TLS handshake (`E2005`).
- **No TLS session resumption / 0-RTT**: Protocol v2.0 performs a full authenticated TLS 1.3 handshake on every connection.
- **Zero re-pairing**: Existing persistent `device_id`, `trusted_devices`, and TLS certificates migrate automatically while preserving the exact SHA-256 fingerprint.

## [1.2.0] — Previous Release
- Persistent device identity, QR pairing, Trusted Devices management, Auto Accept, multi-language support (Indonesian & English), folder transfer, and responsive Windows UI.
