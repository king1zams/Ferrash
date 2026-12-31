# Ferrash Benchmarks

This document reports **real, reproducible measurements** for Ferrash (current codebase **`v2.2.0`**, baseline hardware & loopback dataset collected on **`v2.1.0`**, Protocol v2 `ferrash/2` with TLS 1.3 + mutual certificate verification + streaming SHA-256 + atomic disk commit).

All figures in tables below are **measured** unless explicitly labeled otherwise. Where a category could not be executed in an automated multi-run batch on hardware — or where `v2.1.1` behavior changed (default 128 KiB chunk negotiation and bounded 4-second scanning spinner) and requires fresh hardware re-measurement — it is explicitly labeled without fabricating numbers.

> **Units & Avg-Speed Formula:** All transfer throughput figures use binary **MiB/s** (`1 MiB = 1,048,576 bytes`). Unless noted otherwise, `Avg Speed (MiB/s)` in tables is the **arithmetic mean of per-run MiB/s** (`mean(size_MiB / run_time_s)`). Where per-run variance is high (such as cold JVM warm-up in run 1), the aggregate harmonic speed (`size_MiB / avg_time_s`) is also explicitly reported.

---

## 1. Test Environment

| Component | Measured Hardware & Software |
| :--- | :--- |
| **Windows Host** | Lenovo `20ETA000IA`, Intel Core i5-6200U (2 cores / 4 threads @ 2.30 GHz), 7.89 GB RAM, Windows 11 Home 10.0.26200 (x64), NTFS SSD |
| **Windows Toolchain** | Rust 2021 `--release` (`opt-level = 3`, `lto = true`, `strip = true`), Tokio + `rustls` (`aws_lc_rs`) |
| **Windows Wi-Fi Adapter** | Intel Dual Band Wireless-AC 3165, `802.11n` 2.4 GHz Ch 6, 150 Mbps PHY link, Signal 99% |
| **Android Device** | Samsung Galaxy A16 (`SM-A165F`), Android 17 (API 37; `minSdk 29`, `targetSdk 35`), 7.48 GB RAM (`7,846,240 kB`), `802.11n` 2.4 GHz Ch 6 (RSSI `-47` to `-75 dBm`, `58–78 Mbps` PHY link) |
| **Android Runtime** | Kotlin 2.0.21, Jetpack Compose, Java 17 JVM (for automated unit benchmark) & Android Conscrypt TLS 1.3 (for real-device Wi-Fi / USB runs) |

> **Methodology note:** Every transfer measurement includes full TCP setup, TLS 1.3 handshake + ALPN negotiation, streaming SHA-256 hashing on both sender and receiver, and final disk commit (`MoveFileExW` + `sync_data()` on Windows; `MediaStore.Downloads` or SAF commit on Android). No unencrypted or in-memory mock transfers are used.

---

## 2. Device Discovery & Connection Setup Latency (Measured)

| Metric | Environment | Runs | Avg | Min – Max | Notes |
| :--- | :--- | ---: | ---: | :---: | :--- |
| **mDNS Device Discovery** (`_ferrash._tcp.local.`) | Windows 11 discovering Samsung Galaxy A16 over 2.4 GHz Wi-Fi (`v2_interop_peer mdns-scan 2`) | 5 | `2,175 ms` wall *(includes fixed 2,000 ms browse window)* | `2,065.6 – 2,331.7 ms` | Resolved `SM-A165F` in **5/5 runs** within the 2-second scan window. Time-to-first-packet inside the 2s window was not isolated separately. |
| **Connection Setup — Windows Loopback** (TCP + TLS 1.3 + ALPN `ferrash/2` + `SESSION_HELLO/ACK`) | Windows Rust `--release` (`127.0.0.1`) | 5 | **`23.31 ms`** | `5.50 – 89.38 ms` | First run includes TLS context warm-up (`89.38 ms`); warm runs are `5.5 – 9.0 ms`. |
| **Connection Setup — Android Kotlin Loopback** (TCP + TLS 1.3 + ALPN `ferrash/2` + `SESSION_HELLO/ACK`) | Kotlin JVM (`127.0.0.1`) | 5 | **`138.41 ms`** | `47.13 – 480.58 ms` | First run includes JVM `SSLContext` warm-up (`480.58 ms`); steady-state runs are ~`47 – 55 ms`. |
| **Connection Setup — Real Wi-Fi IPv4** (`Windows → Android`) | 2.4 GHz `802.11n` Wi-Fi (Android foreground) | 5 | **`75.5 ms`** | `47.6 – 127.4 ms` | Measured with Ferrash Android open in foreground (verified `is_v2 = true`). |
| **Connection Setup — Real Wi-Fi IPv6** (`Windows → Android`) | 2.4 GHz `802.11n` Wi-Fi (global IPv6) | 1 | **`201.7 ms`** | — | Single-run verification (`is_v2 = true`). |
| **Connection Setup — USB `adb forward`** (`Windows → Android`) | USB bridge (`127.0.0.1 → phone:53317`) | 5 | **`41.1 ms`** | — | Removes 2.4 GHz radio latency. |

> **Background freeze observation (Measured):** When Ferrash Android is backgrounded while idle on Samsung One UI (Android 17), Samsung's background process freezer suspends the idle process and 5/5 incoming Wi-Fi TCP handshake probes time out (`TCP_TIMEOUT`). Ferrash mitigates this by advertising `ready=0` in mDNS TXT records on `onStop()`. Active transfers run in a foreground service and continue uninterrupted.

---

## 3. Windows Localhost Loopback Benchmark (Measured on v2.1.0 Baseline, 3 Runs / Workload)

Executed with `cargo test --release --test v2_loopback_bench -- --ignored --nocapture` (`file-transfer v2.1.0` baseline; full TLS 1.3 + SHA-256 + NTFS atomic commit). Localhost loopback measures the **crypto, framing, flow-control, and local NTFS commit ceiling** — not Wi-Fi radio throughput.

| Workload | Protocol / Chunk | Runs | Avg Time (ms) | Avg Speed (MiB/s) | Min – Max (MiB/s) |
| :--- | :--- | ---: | ---: | ---: | :---: |
| **1 MiB single** | v1 / 64 KiB | 3 | 29.75 | 34.65 | 26.67 – 38.95 |
| **1 MiB single** | v2 / 64 KiB | 3 | 32.46 | 30.81 | 30.26 – 31.33 |
| **1 MiB single** | v2 / 128 KiB | 3 | 33.33 | 30.01 | 29.60 – 30.31 |
| **1 MiB single** | v2 / 256 KiB | 3 | 34.04 | 29.38 | 29.19 – 29.59 |
| **32 MiB single** | v1 / 64 KiB | 3 | 578.39 | **55.38** | 53.04 – 56.59 |
| **32 MiB single** | v2 / 64 KiB | 3 | 609.06 | 52.55 | 51.81 – 53.04 |
| **32 MiB single** | v2 / 128 KiB | 3 | 607.83 | **52.65** | 51.99 – 53.58 |
| **32 MiB single** | v2 / 256 KiB | 3 | 1,421.86 | 22.67 | 21.23 – 25.50 |
| **100 × 64 KiB** (6.25 MiB) | v1 / 64 KiB | 3 | 404.13 | **15.48** | 15.16 – 16.09 |
| **100 × 64 KiB** (6.25 MiB) | v2 / 64 KiB | 3 | 948.53 | 6.59 | 6.39 – 6.73 |
| **100 × 64 KiB** (6.25 MiB) | v2 / 128 KiB | 3 | 920.61 | 6.79 | 6.76 – 6.84 |
| **100 × 64 KiB** (6.25 MiB) | v2 / 256 KiB | 3 | 951.70 | 6.61 | 5.86 – 7.08 |
| **Folder: 25 files / 5 nested dirs** (4.88 MiB) | v1 / 64 KiB | 3 | 178.04 | **27.43** | 26.99 – 27.91 |
| **Folder: 25 files / 5 nested dirs** (4.88 MiB) | v2 / 64 KiB | 3 | 324.66 | 15.06 | 14.45 – 15.68 |
| **Folder: 25 files / 5 nested dirs** (4.88 MiB) | v2 / 128 KiB | 3 | 332.60 | 14.69 | 14.28 – 14.94 |
| **Folder: 25 files / 5 nested dirs** (4.88 MiB) | v2 / 256 KiB | 3 | 325.46 | 15.01 | 14.83 – 15.34 |

**Observations (Measured):**
- On zero-latency loopback, v2's per-file crash-safe resume metadata persistence and `sync_data()` adds measurable per-file overhead on many-small-file batches (`100 × 64 KiB`: `9.49 ms/file` in v2 vs `4.04 ms/file` in v1).
- For `32 MiB`, `64 KiB` (`52.55 MiB/s`) and `128 KiB` (`52.65 MiB/s`) perform nearly identically on loopback, whereas `256 KiB` dropped to `22.67 MiB/s` due to larger write-chunk/window pacing. Combined with real Wi-Fi testing (§5A, where `128 KiB` reached `3.45 MiB/s` vs `3.03 MiB/s` at `64 KiB`), **`v2.1.1` sets `PREFERRED_CHUNK_BYTES = 128 KiB`** (negotiated via `min(client_pref, server_pref)`, falling back to `64 KiB` with pre-`v2.1.1` peers).

---

## 4. Android Kotlin Loopback Benchmark (Measured on v2.1.0 Baseline, 3 Runs / Workload)

Executed with `gradle -p android :app:testDebugUnitTest --tests com.ferrash.app.TransferBenchmarkTest --info` (Kotlin `V2TransferEngine` sender + receiver, TLS 1.3 + SHA-256 + disk commit):

| Workload | Protocol / Chunk | Runs | Avg Time (ms) | Speed from Avg Time (MiB/s) | Per-Run Mean (MiB/s) | Min – Max (MiB/s) |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: |
| **16 MiB single** | v2 / 64 KiB | 3 | 1,015.15 | **15.76** | 18.82 *(skewed by run-1 JIT warm-up)* | 9.54 – 24.77 |
| **50 × 64 KiB** (3.12 MiB) | v2 / 64 KiB | 3 | 1,216.62 | 2.57 | 2.64 | 2.16 – 3.24 |
| **Folder: 25 files / 5 nested dirs** (4.88 MiB) | v2 / 64 KiB | 3 | 561.89 | **8.69** | 8.70 | 8.46 – 9.02 |

---

## 5. Cross-Platform Real Hardware Benchmarks

### 5A. Windows 11 → Android 17 Over Real 2.4 GHz Wi-Fi (Measured on v2.1.0 Baseline, 2 Runs / Workload)

Measured on `802.11n` 2.4 GHz Ch 6 (`58–65 Mbps` Android PHY link speed, RSSI `-75 dBm`, full TLS 1.3 + SHA-256 + `MediaStore.Downloads` commit, unique filenames per run, Auto Accept enabled). *Re-measurement on `v2.1.1` default 128 KiB negotiation with security hardening applied: **Pending hardware re-run**.*

| Workload | Protocol / Chunk | Runs | Avg Time (ms) | Avg Speed (MiB/s) | Min – Max (MiB/s) | Notes |
| :--- | :--- | ---: | ---: | ---: | :---: | :--- |
| **1 MiB single** | v1 / 64 KiB | 2 | 554.6 | 1.86 | 1.53 – 2.20 | Direct MediaStore write |
| **1 MiB single** | v2 / 64 KiB | 2 | 825.0 | 1.28 | 0.98 – 1.58 | Includes resumable `.part` staging |
| **1 MiB single** | v2 / 128 KiB | 2 | 818.8 | 1.25 | 1.06 – 1.44 | Radio + MediaStore commit bound |
| **1 MiB single** | v2 / 256 KiB | 2 | 794.7 | 1.26 | 1.22 – 1.30 | Radio + MediaStore commit bound |
| **16 MiB single** | v1 / 64 KiB | 2 | 6,476.4 | 2.49 | 2.27 – 2.71 | Baseline on 58–65 Mbps 2.4 GHz link |
| **16 MiB single** | v2 / 64 KiB | 2 | 5,306.3 | **3.03** | 2.85 – 3.20 | +21.7% over v1 on same link |
| **16 MiB single** | v2 / 128 KiB | 2 | 4,647.0 | **3.45** | 3.32 – 3.58 | +38.6% over v1 (~28.9 Mbps app throughput on 58–65 Mbps PHY) |
| **16 MiB single** | v2 / 256 KiB | 2 | 5,075.0 | **3.16** | 3.00 – 3.32 | +26.9% over v1 |
| **30 × 64 KiB** (1.88 MiB) | v1 / 64 KiB | 2 | 3,037.6 | 0.62 | 0.62 – 0.62 | MediaStore insert/publish bound (~101 ms/file) |
| **30 × 64 KiB** (1.88 MiB) | v2 / 64 KiB | 2 | 4,171.2 | 0.45 | 0.43 – 0.47 | MediaStore + resumable `.part` metadata (~139 ms/file) |
| **30 × 64 KiB** (1.88 MiB) | v2 / 128 KiB | 2 | 4,109.0 | 0.46 | 0.45 – 0.46 | Storage/MediaStore latency dominates |
| **30 × 64 KiB** (1.88 MiB) | v2 / 256 KiB | 2 | 4,074.6 | 0.46 | 0.44 – 0.48 | Storage/MediaStore latency dominates |

### 5B. Windows 11 → Android 17 Hardware Pipeline Ceiling via USB `adb forward` (Measured on v2.1.0 Baseline, 2 Runs / Workload)

Eliminates 2.4 GHz Wi-Fi radio constraints to isolate the real cross-platform Rust ↔ Android 17 TLS 1.3 + SHA-256 + `MediaStore.Downloads` storage pipeline:

| Workload | Protocol / Chunk | Runs | Avg Time (ms) | Avg Speed (MiB/s) | Min – Max (MiB/s) |
| :--- | :--- | ---: | ---: | ---: | :---: |
| **1 MiB single** | v1 / 64 KiB | 2 | 164.6 | 6.16 | 5.45 – 6.86 |
| **1 MiB single** | v2 / 64 KiB | 2 | 306.9 | 3.29 | 2.97 – 3.61 |
| **16 MiB single** | v1 / 64 KiB | 2 | 1,140.8 | **14.02** | 13.97 – 14.08 |
| **16 MiB single** | v2 / 64 KiB | 2 | 1,503.4 | **10.64** | 10.53 – 10.76 |
| **16 MiB single** | v2 / 128 KiB | 2 | 1,521.8 | 10.56 | 9.87 – 11.25 |
| **16 MiB single** | v2 / 256 KiB | 2 | 1,514.2 | 10.57 | 10.56 – 10.57 |
| **30 × 64 KiB** (1.88 MiB) | v1 / 64 KiB | 2 | 2,833.4 | 0.66 | 0.66 – 0.66 |
| **30 × 64 KiB** (1.88 MiB) | v2 / 64 KiB | 2 | 3,326.9 | 0.56 | 0.56 – 0.57 |

### 5C. Android 17 → Windows 11 Over Real 2.4 GHz Wi-Fi (Partial / Interactive)

| Workload | Protocol | Runs | Measured Result | Status / Reason |
| :--- | :--- | ---: | :--- | :--- |
| **Single file (`176.6 KiB` `.mcpack`, SAF + mTLS + Auto Accept)** | v2 / 64 KiB | 1 | `~450 ms`, SHA-256 bit-for-bit verified | **Measured (single run, v2.1.0)** via interactive Android file picker |
| **Large file (`816.2 MiB` `.mp4`, live UI observation)** | v2 / 64 KiB | 1 (partial) | Observed `1.7 MiB/s` sustained early throughput on 2.4 GHz Wi-Fi before manual cancel/resume testing | **Measured (partial live transfer, v2.1.0)** |
| **Automated multi-run `Android → Windows` Wi-Fi batch** (1 MiB / 16 MiB / 30×64 KiB / Folder) | v2 | 0 | — | **Not Tested (Blocked by manual SAF file picker):** Android outbound transfers require interactive user file/folder selection via Android's Storage Access Framework (`ActivityResultContracts.OpenMultipleDocuments` / `OpenDocumentTree`) and cannot be driven headless via `adb` without adding an instrumented test harness. Bidirectional Rust ↔ Kotlin protocol correctness is continuously verified via `CrossPlatformV2InteropTest` (both directions). |
| **Over-the-air Wi-Fi 5 GHz / Wi-Fi 6** | v2 | 0 | — | **Not Tested:** Test router operates on 2.4 GHz `802.11n` only. Higher Wi-Fi PHY speeds are theoretically bounded by the USB pipeline ceiling (`10.6 – 14.0 MiB/s` on SM-A165F) rather than the 2.4 GHz radio (`3.0 – 3.45 MiB/s`) — **Theoretical / Unverified on 5 GHz hardware**. |
| **Over-the-air multi-run nested folder Wi-Fi batch** | v2 | 0 | — | **Not Tested over Wi-Fi**; verified in 3-run loopback suites on both Windows (`15.06 MiB/s` for 25 files / 5 nested dirs) and Android Kotlin (`8.69 MiB/s` from avg time / `8.70 MiB/s` per-run mean for 25 files / 5 nested dirs). |

---

## 6. Resource Usage — CPU & Memory (Measured)

> **Windows CPU percentage basis:** All Windows CPU percentages are normalized to **total system capacity across 4 logical threads** on the Intel Core i5-6200U (`100%` = all 4 threads saturated; `16.87%` ≈ `0.67` logical threads).

| Process / Workload | Platform | CPU Usage | Memory (RAM) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Rust Transfer Engine (Active Benchmark)** — 45 consecutive transfers (sender + receiver in same process, TLS 1.3 + SHA-256 + NTFS commit) | Windows 11 (`i5-6200U`, 4 logical threads) | **`16.87%`** of 4-thread capacity (`17.08 s` CPU over `25.30 s` wall) | **Peak Working Set: `46.00 MB`** (`38.19 MB` Private) | Measured on `v2.1.0` baseline; proves streaming transfer engine stays well under 50 MB RAM even with both peers in-process. |
| **Windows GUI App (Idle Standby, visible window)** | Windows 11 (`file-transfer.exe`) | **`17.38%`** on `v2.1.0` *(**Needs re-measurement on `v2.1.1+`**)* | **Working Set: `90.12 MB`** (`36.49 MB` Private, 10 threads) on `v2.1.0` | `v2.1.0` sample reflected continuous `egui::Spinner` repaints; `v2.1.1` bounded the scanning spinner to 4 seconds with a single scheduled wake-up. Post-fix idle CPU requires fresh hardware measurement (no fabricated figure is claimed here). |
| **Android App (Idle / Background)** | Samsung Galaxy A16 (Android 17, `dumpsys meminfo com.ferrash.app`) | `< 1%` (idle/frozen) | **Total PSS: `79.3 MB`** (`81,205 kB`), Total RSS: `167.6 MB` (`171,592 kB`), Swap PSS: `28.0 MB` | Measured on `v2.1.0` baseline; standard Compose + Android runtime footprint. |
| **Android Kotlin Transfer Engine (JVM Heap Delta)** — 9 consecutive transfers up to 16 MiB | JVM Unit Benchmark (`TransferBenchmarkTest`) | — | Heap before: `40.94 MB`, after GC: `27.23 MB` | Confirms bounded streaming buffers; whole files are never buffered in RAM. |

---

## 7. How to Reproduce These Benchmarks

### Windows Localhost Loopback (3 runs per workload + 5-run handshake)
```powershell
cargo test --release --test v2_loopback_bench -- --ignored --nocapture
```

### Android Kotlin Localhost Loopback (3 runs per workload + 5-run handshake + heap delta)
```powershell
cd android
gradle :app:testDebugUnitTest --tests com.ferrash.app.TransferBenchmarkTest --info
```

### Live Cross-Platform Rust ↔ Kotlin Bidirectional Interop
```powershell
cargo build --example v2_interop_peer
cd android
gradle :app:testDebugUnitTest --tests com.ferrash.app.CrossPlatformV2InteropTest --info
```

### Live Over-the-Air Wi-Fi Discovery, Handshake & Transfer (`Windows → Android`)
1. Open Ferrash on Android on the same Wi-Fi network, pair once (QR or Verify & Trust), and enable **Auto Accept** temporarily for zero human click latency.
2. Run from the Windows host:
```powershell
# 1) Measure mDNS discovery (2-second browse window)
cargo run --release --example v2_interop_peer -- mdns-scan 2

# 2) Measure live TLS 1.3 + ALPN ferrash/2 handshake latency
cargo run --release --example v2_interop_peer -- handshake <ANDROID_IP> 53317

# 3) Run live Wi-Fi transfer benchmark (replace <ANDROID_IP>, <FINGERPRINT>, and identity dir)
cargo run --release --example v2_interop_peer -- bench-wifi <ANDROID_IP> 53317 <FINGERPRINT> <CLIENT_ID_DIR>
```
