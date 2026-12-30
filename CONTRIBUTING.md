# Contributing to Ferrash

Thank you for your interest in contributing to Ferrash.

## Development Prerequisites

- **Windows (Rust):** Rust stable toolchain (`1.80+`) with `cargo` and `clippy`.
- **Android (Kotlin):** JDK 17, Android SDK (API 35), and Gradle 8.9 (or Android Studio).

## Local Checks Before Opening a Pull Request

### Windows (Rust)
```powershell
cargo clippy --all-targets -- -D warnings
cargo test
```

### Android (Kotlin)
```powershell
cd android
gradle :app:testDebugUnitTest :app:assembleDebug
```

## Guidelines

- Keep wire changes strictly aligned with [`PROTOCOL.md`](PROTOCOL.md) across both Rust and Kotlin.
- Never weaken TLS 1.3 enforcement, certificate pinning, path validation, or SHA-256 integrity checks.
- Do not commit signing keystores (`*.jks`, `*.p12`), `android/keystore.properties`, `android/local.properties`, or personal identity files.
- Add automated tests for any new protocol, resume, diagnostics, or storage behavior.
- Keep user-facing strings localized in both Indonesian and English (`src/i18n.rs` and `android/app/src/main/res/values*/strings.xml`).
