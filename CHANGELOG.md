# Changelog

All notable changes to Ferrash are documented in this file.

## [2.2.0] — 2026-12-31

### Added
- **In-App Android QR Pairing Scanner**: Added an in-app QR code scanner (`CameraX` + `ZXing`, using `android.permission.CAMERA` with optional camera hardware) alongside manual pairing code input so users can pair devices directly inside the app.
- **Windows Large-Folder Auto-Batch & Async Scan**: Added non-blocking background folder scanning, virtualized selected-file list rendering, and automatic sequential batch splitting for selections exceeding `2,000` files (cancellable at any time).

### Security & Reliability
- **Comprehensive Security Hardening**: Hardened transfer protocol validation, pairing, device discovery, persistent identity storage, and cross-platform path/filename checks across both Windows and Android.
- **Resume & Resource Limit Stability**: Improved resumable transfer validation, storage space reservation handling, transfer timeout/progress checks, and cross-platform path length enforcement.
- **Dependencies**: Added direct Rust dependencies `libc` (Unix targets only) for Unix disk-space checks and `icu_normalizer` for full Unicode NFC normalization.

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
