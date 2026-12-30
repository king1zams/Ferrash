<p align="center">
  <img src="assets/ferrash-banner.png" alt="Ferrash — Local file sharing between Windows and Android" width="100%" />
</p>

<h1 align="center">Ferrash</h1>

<p align="center">
  <strong>Private, cross-platform local file sharing between Windows and Android — no cloud, no accounts, no cables.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.1.0-4A86F7?style=flat-square" alt="Version: 2.1.0" />
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Android-4A86F7?style=flat-square" alt="Platform: Windows and Android" />
  <img src="https://img.shields.io/badge/Protocol-v2%20(ferrash%2F2)-34D399?style=flat-square" alt="Protocol: v2 (ferrash/2)" />
  <img src="https://img.shields.io/badge/Transport-TLS%201.3%20%2B%20mTLS-F59E0B?style=flat-square" alt="Transport: TLS 1.3 + mTLS" />
  <img src="https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square" alt="License: MIT" />
</p>

---

## Overview

**Ferrash** is an open-source local-network file transfer application built natively for **Windows** (Rust + `egui`/`eframe`) and **Android** (Kotlin + Jetpack Compose). Files and nested folders move directly between devices over your local Wi-Fi or LAN with no external servers, no accounts, and no telemetry.

Ferrash uses **Protocol v2 (`ferrash/2`)** over mandatory **TLS 1.3** with mutual certificate verification (mTLS), persistent hardware/OS-protected device identities, paginated manifests, credit-based flow control, cryptographically verified resumable transfers, and end-to-end **SHA-256** verification — while maintaining backward compatibility with legacy v1 peers via TLS ALPN.

---

## Implemented Features

- **Bidirectional File & Folder Transfers**: Send single files, multi-file batches, or recursive folder trees (preserving subdirectory structure on both Windows NTFS and Android `MediaStore.Downloads` / SAF) up to **2,000 files** per offer.
- **Resumable Transfers**: Interrupted transfers persist verified partial progress across network drops and app restarts, exposing **Resume**, **Retry from beginning**, and **Cancel** actions. On Android, active transfers can also be paused manually from the app or notification shade.
- **Smart Connection Diagnostics**: Replaces generic *"Device unreachable"* errors with stage-by-stage diagnostics (`Discovery → Address Resolution → TCP → TLS → Handshake → Transfer`), structured error codes, suggested fixes, expandable non-sensitive technical details, and a read-only **Run Diagnostics** check.
- **Persistent Identity & QR Pairing**: Generates an ECDSA P-256 identity once per device, stored with **Windows DPAPI + owner-only NTFS ACLs** and **Android Keystore AES-256-GCM wrapping**. Supports explicit first-time trust confirmation, QR pairing (`ferrash://pair?v=1&...`), fingerprint pinning, and immediate revocation.
- **Trusted Devices & Background Auto Accept**: Off by default. When enabled, cryptographically trusted peers are accepted automatically in background receiver tasks (even when the Windows window is minimized) while unknown devices still require manual approval.
- **Automatic Discovery & Manual Connect**: Discovers nearby Ferrash peers via mDNS (`_ferrash._tcp.local.`) with dual-stack IPv4/IPv6 support and receiver readiness hints (`ready=1|0`), plus manual IP + port fallback.
- **Native UI & Android Transfer Notification**: Consistent dark and light themes across Windows and Android, bilingual interface (Indonesian & English), and a compact Android foreground-service transfer notification with progress, speed, ETA, and inline controls.

---

## Architecture Overview

```text
+-----------------------------------+      TLS 1.3 + mTLS (TCP :53317)      +-----------------------------------+
|         Ferrash Windows           | <===================================> |         Ferrash Android           |
|   Rust + egui/eframe + Tokio      |   ALPN "ferrash/2" (16B framing)      |   Kotlin + Jetpack Compose        |
|   - mdns-sd dual-stack discovery  |   Fallback: "ferrash/1" (5B framing)  |   - Android NSD (API 34+ dual)    |
|   - rustls + DPAPI / NTFS ACL     |   Paginated Manifests + Resume v2     |   - SSLSocket + Keystore TEE      |
|   - MoveFileExW atomic commit     |   WINDOW_UPDATE + SHA-256 Integrity   |   - MediaStore Downloads / SAF    |
+-----------------------------------+                                       +-----------------------------------+
```

For detailed module layouts, threat boundaries, and wire specifications, see:
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture, security boundaries, and platform modules
- [PROTOCOL.md](PROTOCOL.md) — Normative Ferrash Protocol v2 (`ferrash/2`) wire specification & v1 compatibility appendix
- [CHANGELOG.md](CHANGELOG.md) — Release history

---

## Supported Platforms

| Platform | Minimum Requirement | Stack |
| :--- | :--- | :--- |
| **Windows** | Windows 10 / 11 (x64) + MSVC 2015–2022 x64 Redistributable | Rust 2021, `egui`/`eframe`, Tokio, `rustls`, Win32 DPAPI / ACL |
| **Android** | Android 10 (API 29) or newer *(tested up to Android 17 / API 37)* | Kotlin 2.0, Jetpack Compose, Material 3, Android NSD, SAF, Android Keystore |

---

## Installation

### Windows
1. Download `Ferrash-v2.1.0-windows-x64.zip` (portable) or `Ferrash-v2.1.0-windows-x64-setup.exe` (installer) from [GitHub Releases](https://github.com/king1zams/Ferrash/releases).
2. Extract and launch `Ferrash.exe` (or run the installer).
3. When prompted by Windows Defender Firewall on first launch, allow access on **Private networks** (TCP `53317` and mDNS UDP `5353`).

### Android
1. Download `Ferrash-v2.1.0-android.apk` from [GitHub Releases](https://github.com/king1zams/Ferrash/releases).
2. Install the APK on your Android device (allow installs from your browser or file manager if prompted).
3. Open **Ferrash**.

> **Sideloading note:** Because the standalone APK is distributed outside Google Play, Google Play Protect may display an *"Unrecognized app"* scan prompt during installation. You can inspect all source code in this repository or compile the APK yourself below.

---

## Usage

1. Connect both your Windows PC and Android device to the same Wi-Fi network (without AP/client isolation).
2. Open **Ferrash** on both devices; nearby peers appear automatically on the Home screen.
3. If discovery is blocked by your router, use **Add manually** (Windows) or **Manual Connect** (Android) with the peer's IPv4/IPv6 address and port (`53317`), or run **Connection Diagnostics** to pinpoint the exact failure stage.
4. Choose files or a folder, select the destination device, and click **Send**.
5. On the receiving device, inspect the sender identity, file list, and size, then click **Accept** or **Decline** (optionally check **Trust this device** or scan the peer's **Pairing QR** to pair cryptographically).
6. If a transfer is interrupted or paused, click **Resume** to continue from the last SHA-256-verified offset, or **Retry from beginning** to restart cleanly.

---

## Benchmarks (Measured)

All results below were measured with **full TLS 1.3 encryption**, **streaming SHA-256 verification**, and **atomic disk commit** on an Intel Core i5-6200U Windows 11 laptop and a Samsung Galaxy A16 (`SM-A165F`, Android 17) over 2.4 GHz `802.11n` Wi-Fi (`58–65 Mbps` PHY) and localhost loopback. Full multi-run tables, CPU/RAM measurements, untested scenarios, and reproduction commands are in [BENCHMARKS.md](BENCHMARKS.md).

| Environment & Workload | Protocol / Chunk | Runs | Avg Time | Avg Speed |
| :--- | :--- | ---: | ---: | ---: |
| **Real 2.4 GHz Wi-Fi** (`Windows → Android`, `16 MiB` single) | v1 / 64 KiB | 2 | 6,476.4 ms | 2.49 MB/s |
| **Real 2.4 GHz Wi-Fi** (`Windows → Android`, `16 MiB` single) | v2 / 64 KiB | 2 | 5,306.3 ms | 3.03 MB/s |
| **Real 2.4 GHz Wi-Fi** (`Windows → Android`, `16 MiB` single) | v2 / 128 KiB | 2 | 4,647.0 ms | **3.45 MB/s** |
| **USB `adb forward` pipeline ceiling** (`Windows → Android`, `16 MiB`) | v2 / 64 KiB | 2 | 1,503.4 ms | **10.64 MB/s** |
| **Windows Loopback** (`Rust --release`, `32 MiB` single) | v2 / 64 KiB | 3 | 609.06 ms | **52.55 MB/s** |
| **Windows Loopback** (`Rust --release`, `Folder 25 files / 4.88 MiB`) | v2 / 64 KiB | 3 | 324.66 ms | 15.06 MB/s |
| **Android Kotlin Loopback** (`16 MiB` single) | v2 / 64 KiB | 3 | 1,015.15 ms | **18.82 MB/s** |
| **Android Kotlin Loopback** (`Folder 25 files / 4.88 MiB`) | v2 / 64 KiB | 3 | 561.89 ms | 8.70 MB/s |
| **Connection Setup — Real Wi-Fi IPv4** (TCP + TLS 1.3 + `ferrash/2`) | v2 | 5 | **75.5 ms** | — |
| **Active Rust Engine RAM** (sender + receiver in-process benchmark) | v2 | — | — | **46.0 MB peak WS** |

---

## Building from Source

### Prerequisites
- **Windows**: Rust toolchain (`rustc` + `cargo`, edition 2021) and Windows MSVC Build Tools.
- **Android**: JDK 17, Android SDK Platform 35, Android Build-Tools, and Gradle 8.9 (or Android Studio).

### Windows
```powershell
git clone https://github.com/king1zams/Ferrash.git
cd Ferrash

cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```
Output binary: `target/release/file-transfer.exe`.

### Android
```powershell
# Optional: build the Rust interop helper so CrossPlatformV2InteropTest runs live Rust <-> Kotlin tests
cargo build --example v2_interop_peer

cd android
gradle :app:testDebugUnitTest :app:assembleDebug
```
To build a signed release APK, copy `android/keystore.properties.example` to `android/keystore.properties` (gitignored) with your own release keystore credentials (or export `FERRASH_KEYSTORE_PATH`, `FERRASH_KEYSTORE_PASSWORD`, `FERRASH_KEY_ALIAS`, `FERRASH_KEY_PASSWORD`) and run:
```powershell
gradle :app:assembleRelease
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor guidelines and benchmark reproduction steps.

---

## Known Limitations & Roadmap

### Current Limitations
- **Local network only**: Both devices must be on the same LAN/Wi-Fi subnet without client isolation.
- **Android idle background freeze**: Devices with aggressive power management (e.g., Samsung One UI) freeze idle background apps; Ferrash advertises `ready=0` when backgrounded idle and resumes receiving when brought to the foreground (active transfers continue in the background via a foreground service).
- **Windows idle GUI CPU**: The Windows `egui` window uses periodic repaints (~17% CPU on a 2-core i5-6200U while visible and idle) and is targeted for repaint throttling.
- **Windows manual Pause button**: Windows supports Resume, Retry from beginning, and Cancel on interrupted transfers; an explicit Pause button on active outbound transfers is currently available on Android only.
- **Session-only transfer history**: Transfer history is not yet persisted across restarts.
- **Windows "Open at startup"**: Setting is saved in `config.json`, while Windows Registry startup integration is not yet implemented.

### Planned Roadmap
- Idle GUI repaint throttling on Windows to reduce standby CPU usage.
- Manual Pause button on Windows outbound transfers.
- Persistent transfer history storage.
- Windows Registry autostart integration.
- macOS and Linux desktop support.

---

## License

Ferrash is open-source software licensed under the [MIT License](LICENSE).
