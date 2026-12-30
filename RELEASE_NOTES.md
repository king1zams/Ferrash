# Ferrash v2.1.0 — Release Notes

Ferrash v2.1.0 is a stability, usability, and diagnostics release built on **Ferrash Protocol v2 (`ferrash/2`)** for **Windows (x64)** and **Android (API 29+)**.

## Highlights

- **Resumable File Transfers (Windows ↔ Android)**: Interrupted transfers preserve valid partial data and can be continued from the last verified offset after a network drop or application restart — with explicit **Resume**, **Retry from beginning**, and **Cancel** actions. On Android, active transfers can also be paused manually from the Activity screen or notification shade.
- **Smart Connection Diagnostics**: Replaces generic *"Device unreachable"* errors with stage-by-stage diagnostics (`Discovery → Address Resolution → TCP → TLS → Handshake → Transfer`), structured error codes, actionable recovery guidance, expandable non-sensitive technical details, and a read-only **Run Diagnostics** check.
- **Quiet Precision UI Redesign**: Refined, consistent dark and light themes across both the native Windows desktop app (`egui`/`eframe`) and Android app (Jetpack Compose / Material 3).
- **Minimal Instant Android Transfer Notification**: Clean notification layout showing transferred size, speed, ETA, and quick `Pause` / `Resume` / `Cancel` controls immediately when switching away from Ferrash during an active transfer.
- **Protocol v2 Security & Reliability**: Mandatory TLS 1.3 with mutual certificate verification (mTLS), DPAPI + NTFS ACL key protection on Windows, Android Keystore AES-256-GCM key wrapping on Android, paginated manifests up to 2,000 files, folder structure preservation, and end-to-end SHA-256 verification.

## Upgrade & Compatibility Notes

- **Protocol compatibility**: Ferrash v2.1.0 negotiates `ferrash/2` via TLS 1.3 ALPN and retains backward compatibility with legacy v1 peers (`ferrash/1`).
- **Android upgrade (`versionCode = 4`)**: Properly increments `versionCode` over `v1.2.0`/`v2.0.0` (`versionCode = 3`) so existing persistent device identities and trusted devices are preserved during in-place APK upgrades.
- **Zero re-pairing**: Existing persistent ECDSA P-256 identities and trusted device records remain valid across upgrades.

## Known Limitations

- **Local network only**: Both devices must be reachable on the same Wi-Fi/LAN subnet without AP/client isolation.
- **Android background receiving**: On devices with aggressive background process freezing (e.g., Samsung One UI), Ferrash Android advertises `ready=0` when backgrounded idle; keep Ferrash open in the foreground to receive new incoming offers (active transfers continue in the background via the foreground service).
- **Windows manual Pause button**: Windows supports Resume, Retry from beginning, and Cancel on interrupted transfers; a manual Pause button for active outbound transfers on Windows is planned for a future release.
- **Windows "Open at startup"**: The toggle is persisted in `config.json`, while Windows Registry startup registration is not yet implemented.
- **Transfer history persistence**: Transfer history is currently scoped to the active application session.
- **Sideloaded Android APK prompt**: Installing standalone APKs outside Google Play may show a Google Play Protect scan prompt.

## Verification

- See [BENCHMARKS.md](BENCHMARKS.md) for measured throughput, latency, discovery, CPU, and RAM benchmarks and reproduction steps.
- See [CHANGELOG.md](CHANGELOG.md) for the complete list of changes.
