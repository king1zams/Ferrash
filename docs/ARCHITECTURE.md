# Ferrash Architecture

This document describes the **actual implemented architecture** of Ferrash across Windows (Rust) and Android (Kotlin).

## High-Level Component Map

```text
+-----------------------------------+        TLS 1.3 (ALPN ferrash/2 | v1)        +------------------------------------+
|       Ferrash Windows (Rust)      | <=========================================> |      Ferrash Android (Kotlin)      |
+-----------------------------------+                                             +------------------------------------+
| UI: egui / eframe (Quiet Precision|                                             | UI: Jetpack Compose (Material 3)   |
|     dark/light, responsive layout)|                                             |     isolated @Immutable StateFlows |
+-----------------------------------+                                             +------------------------------------+
| Network & App Engine (Tokio):     |                                             | Transfer & App Engine (Coroutines):|
|  - discovery.rs (mDNS IPv4/IPv6)  |                                             |  - MdnsDiscoveryManager (NSD/API34)|
|  - tls.rs (rustls + DPAPI ACL)    |                                             |  - FerrashTls (JSSE + Keystore GCM)|
|  - v2_engine.rs (ALPN v2/v1)      |                                             |  - V2TransferEngine (ALPN v2/v1)   |
|  - resume.rs (Inbound+Outbound)   |                                             |  - ResumeStore (Inbound+Outbound)  |
|  - diagnostics.rs (Smart Diag)    |                                             |  - ConnectionDiagnostics           |
|  - pairing.rs (QR URI encoder)    |                                             |  - PairingPayload (QR URI encoder) |
+-----------------------------------+                                             +------------------------------------+
| Storage:                          |                                             | Storage & Background Service:      |
|  - file_manager.rs (path guards)  |                                             |  - TransferStorage (MediaStore/SAF)|
|  - win_security.rs (MoveFileExW)  |                                             |  - TransferForegroundService       |
+-----------------------------------+                                             +------------------------------------+
```

## Key Design Decisions Implemented

### 1. Native Per-Platform Architecture
- **Windows:** Native Rust binary (`eframe`/`egui` UI + multi-threaded `tokio` runtime). No Electron/WebView runtime overhead.
- **Android:** Native Kotlin + Jetpack Compose (`minSdk 29`, `targetSdk 35`) using `Dispatchers.IO` for networking and file streaming, keeping the UI thread free for 60–120 fps rendering.

### 2. Decoupled Background Receiving
- On Windows, incoming TCP/TLS connections, Auto Accept policy checks (`ReceivePolicy`), and `paused` rejections are evaluated inside Tokio background tasks rather than depending on `eframe::App::update()` ticks. Minimizing the window does not stall Auto Accept or incoming transfers.
- On Android, `TransferForegroundService` (`foregroundServiceType="dataSync"`) promotes active transfers to a foreground service and pushes live progress updates directly via `NotificationManager.notify()` with Pause, Resume, and Cancel actions.

### 3. Security & Privacy Boundaries
- **Transport:** Mandatory TLS 1.3 with full authenticated handshakes; no plaintext fallback, no TLS 1.2 downgrade, no cleartext Android HTTP (`usesCleartextTraffic="false"`).
- **Identity & Trust:** Persistent ECDSA P-256 keys wrapped with Windows DPAPI + owner-only NTFS ACLs on Windows and Android Keystore AES-256-GCM on Android. Auto Accept is OFF by default and only activates when both `device_id` and the mTLS-verified SHA-256 certificate fingerprint match a paired entry in `trusted_devices`.
- **Filesystem Containment:** All incoming filenames and `relative_path` values are validated before approval and before creating directories or files. Path traversal (`..`), Windows reserved names, Unicode BiDi spoofing characters, and symlink/junction escapes are rejected.
- **Atomic Commit & Integrity:** Files stream through bounded reusable buffers while computing SHA-256. Final destinations are committed atomically (`MoveFileExW` on Windows; `MediaStore` `IS_PENDING = 0` or SAF commit on Android) only after size and SHA-256 match.

### 4. Crash-Safe Resume Persistence
- **Receiver (`ResumeStore`):** Stores per-session metadata (keyed by `(peer_fingerprint, transfer_id)`) and `.part` paths with a 24-hour TTL and max 16 retained sessions.
- **Sender (`OutboundResumeStore`):** Persists one atomic JSON record upon `TRANSFER_DECISION` approval (no per-chunk disk writes), updates on file completion/pause/interruption, and automatically recovers in-flight `Transferring`/`Resuming` entries to `Interrupted` on startup after a crash or unclean exit.

### 5. Smart Connection Diagnostics
- Both platforms separate failures into six explicit stages: **Discovery → Address Resolution → TCP Connection → TLS Handshake → Application Handshake → Transfer Initialization / Resume**.
- Candidate IP selection prioritizes LAN IPv4 and global IPv6 over VPN/CGNAT (Tailscale `100.64.0.0/10`) and rejects unscoped IPv6 link-local addresses before dialing, with automatic fallback across remaining candidates.
