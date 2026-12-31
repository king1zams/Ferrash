# Ferrash v2.2.0 — Release Notes

Feature and security-hardening release for **Windows** and **Android** (Protocol v2 `ferrash/2`).

## What's New

- **In-App Android QR Pairing Scanner**:
  - Pair devices directly inside Ferrash Android using the built-in QR scanner (`CameraX` + `ZXing`, optional camera hardware) or manual pairing code paste.
- **Windows Large-Folder Auto-Batch & Async Scan**:
  - Folder scans run asynchronously off the UI thread with virtualized file-list rendering, and selections exceeding `2,000` files are automatically split into sequential batches.

## Security & Reliability

- Comprehensive security hardening across transfer protocol handling, pairing, device discovery, persistent identity storage, and cross-platform path/filename validation.
- Improved resumable transfer stability, storage space checks, and platform path validation.
- Added direct Rust dependencies `libc` (Unix targets only) and `icu_normalizer`.

## Upgrade Notes

- **Android (`versionCode = 6`, `versionName = "2.2.0"`)**: Safe in-place upgrade from `v2.1.1` (`versionCode = 5`), preserving your persistent device identity and trusted devices.
- **Windows**: Install `Ferrash-v2.2.0-windows-x64-setup.exe` or extract `Ferrash-v2.2.0-windows-x64.zip`.
