# Ferrash v2.1.1 — Release Notes

Patch release fixing two performance issues on **Windows** and **Android** (Protocol v2 `ferrash/2`).

## What's Fixed

- **128 KiB Chunk Size Negotiation (Windows & Android)**:
  - Both platforms previously hardcoded `preferred_chunk_bytes` to `64 KiB`, preventing `negotiate_chunk_size()` from ever negotiating larger chunks.
  - Added `PREFERRED_CHUNK_BYTES = 128 KiB` on both Rust and Kotlin so v2.1.1 peers automatically negotiate `128 KiB` chunks (measured at `3.45 MB/s` vs `3.03 MB/s` for `64 KiB` on 16 MiB real 2.4 GHz Wi-Fi transfers in [BENCHMARKS.md](BENCHMARKS.md)).
  - Fully backward compatible with older peers supporting `64 KiB` only.
- **Windows Idle GUI CPU Fix**:
  - The discovery scanning spinner on the Windows Home screen no longer triggers continuous `egui` repaints while idle in the background. It now runs for 4 seconds after scanning starts/refreshes and schedules a single wake-up to hide itself, while mDNS discovery continues running normally in the background.

## Upgrade Notes

- **Android (`versionCode = 5`, `versionName = "2.1.1"`)**: Safe in-place upgrade from `v2.1.0` (`versionCode = 4`), preserving your persistent device identity and trusted devices.
- **Windows**: Install `Ferrash-v2.1.1-windows-x64-setup.exe` or extract `Ferrash-v2.1.1-windows-x64.zip`.
