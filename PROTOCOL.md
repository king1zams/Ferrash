# Ferrash Local Transfer Protocol (`PROTOCOL.md`)

> **Current Wire Version:** `2.0` (TLS ALPN: `ferrash/2`)  
> **Legacy Compatibility:** `1.0` (TLS ALPN: `ferrash/1` or omitted ALPN; 5-byte framing)  
> **Scope:** Authoritative wire specification implemented by Ferrash Windows (Rust: `src/network/`, `src/storage/`) and Ferrash Android (Kotlin: `android/app/src/main/java/com/ferrash/app/network/`, `transfer/`).

---

## 1. Layer Separation

1. **Discovery (mDNS / DNS-SD — unauthenticated hint only):**
   - Service type: `_ferrash._tcp.local.` (Android `NsdManager`: `_ferrash._tcp.`), IPv4 + IPv6.
   - Instance name: `ferrash-<short_id>` (first 8 alphanumeric chars of `device_id`).
   - TXT records: `id` (required), `name`, `dtype` (`windows|android|other`), `ver=1.0`, `pv=2.0,1.0`, `ready=1|0`.
   - Discovery never authenticates a device or grants trust.
2. **Persistent Cryptographic Identity & Trust Store:**
   - Each device generates a UUID v4 `device_id` and ECDSA P-256 X.509v3 self-signed certificate (5-year validity, `notBefore = now - 24h`) once on first run.
   - **Windows:** `%APPDATA%\Ferrash\identity_cert.der` + DPAPI-encrypted `identity_key.dpapi` (owner-only NTFS ACL). Non-Windows targets fail closed on DPAPI/disk-space helpers instead of falling back to plaintext.
   - **Android:** `<filesDir>/ferrash_identity.p12.enc` wrapped with Android Keystore AES-256-GCM (mode `0600`). Fresh identity generation and resets are **fail-closed** (never silently writing plaintext `.p12`); legacy plaintext `.p12` files migrate automatically with a persistent UI warning and recovery reset option if migration fails.
   - Corrupted or unreadable identity files are never silently overwritten.
   - Out-of-band pairing QR URI (`ferrash://pair?v=1&id=...&name=...&type=...&fp=<64-HEX>&port=...&ip=...`, max `1024` bytes, duplicate parameters rejected) carries only a reference fingerprint; trust is recorded only after a live TLS 1.3 handshake verifies the peer owns the private key matching `fp`.
3. **Transport Security:**
   - Dual-stack TCP (`[::]` with `IPV6_V6ONLY = false`, fallback `0.0.0.0`, default port `53317`, valid range `1024..=65535`).
   - Mandatory **TLS 1.3 (RFC 8446)** with SNI `"ferrash.local"` and strict `notBefore`/`notAfter` certificate validation (`E2005`). No plaintext or TLS 1.2 fallback.
   - Optional-to-mandatory **mTLS**: servers request client certificates (`offer_client_auth` / `wantClientAuth`), and Ferrash clients always present their persistent certificate. Auto Accept and Resume require an authenticated mTLS peer fingerprint. Unauthenticated v1/v2 offers always display `"UNVERIFIED"` in the approval dialog (never JSON-claimed fingerprints).
   - Pinned 256-bit SHA-256 certificate verification on every connection to a trusted peer (`E2002` on mismatch).
   - **No TLS session resumption / 0-RTT:** Explicitly enforced in Rust (`rustls` `NoClientSessionStorage` / `NoServerSessionStorage`). On Android (JSSE/Conscrypt, which has no standard API flag to disable TLS 1.3 session tickets globally), Ferrash creates a fresh `SSLContext` per outbound connection, sets `sessionCacheSize = 1` and `sessionTimeout = 1s`, and calls `sslSocket.session.invalidate()` immediately after handshake completion.
4. **Application Framing (`ferrash/2`):**
   - Fixed 16-byte Big-Endian binary header, paginated JSON manifests, binary `FILE_CHUNK` streaming, credit-based flow control (`WINDOW_UPDATE`), explicit 17-state machine, structured error codes (`E1001..E5007`), and authenticated 5-message resume.

---

## 2. Protocol Version Negotiation (ALPN)

| Client ALPN Offer | Server ALPN Config | Negotiated ALPN | Wire Framing Selected |
|---|---|---|---|
| `["ferrash/2", "ferrash/1"]` | `["ferrash/2", "ferrash/1"]` | `"ferrash/2"` | **v2 (16-byte header)** |
| `["ferrash/2", "ferrash/1"]` | None (legacy v1.0–v1.2 server) | None / `""` | **v1 (5-byte header)** |
| None (legacy v1.0–v1.2 client) | `["ferrash/2", "ferrash/1"]` | None / `""` | **v1 (5-byte header)** |
| Unsupported ALPN | `["ferrash/2", "ferrash/1"]` | TLS alert `no_application_protocol` | Rejected (`E3001`) |

v1 and v2 frames are never parsed ambiguously on the same TLS stream.

> **Platform ALPN offer details:**
> - **Handshake probes:** Both Windows (Rust) and Android (Kotlin) offer `["ferrash/2", "ferrash/1"]` and fall back to v1 on the same TLS stream if the peer omits ALPN.
> - **Outbound transfers:** Windows (`run_v2_send_transfer`) offers `["ferrash/2"]` and opens a separate legacy v1 fallback connection if the peer rejects v2; Android (`runV2SendTransfer`) offers `["ferrash/2", "ferrash/1"]` and falls back to v1 if `ferrash/2` is not selected.
> - **Resume:** Both Windows and Android offer `["ferrash/2"]` only.

> **Session field verification:** Both platforms enforce strictly monotonic per-connection `msg_id` (`>= 1`) and verify `SESSION_ACK.in_reply_to == SESSION_HELLO.msg_id`. Other session fields (`client_nonce`, `server_nonce`, `session_id`, `stream_id`, `protocol_minor`) are format-validated metadata; cryptographic channel binding, authentication, and replay protection are enforced at the **TLS 1.3 + certificate fingerprint pinning** layer rather than application-level MACs over those fields.

---

## 3. Protocol v2 Binary Frame Header (16 Bytes)

All multi-byte integers are unsigned Big-Endian. Every header field is validated before allocating any payload buffer.

```text
Offset  Width  Field         Allowed Values
------  -----  ------------  ------------------------------------------------------
0       1 B    version       u8: MUST be 0x02
1       1 B    flags         0x01 = FLAG_END_STREAM, 0x02 = FLAG_ACK_REQUIRED,
                             0x04 = FLAG_PRIORITY, 0xF8 = Reserved (MUST be 0)
2       1 B    msg_type      u8 opcode
3       1 B    reserved      u8: MUST be 0x00
4       4 B    stream_id     u32 BE: 0 = session control; 1..=0x7FFFFFFF = transfer
8       4 B    msg_id        u32 BE: monotonic sequence ID per sender (>= 1)
12      4 B    payload_len   u32 BE: exact byte length following byte 15
```

### Message Type Registry

| `msg_type` | Name | Encoding | Stream ID | Max Payload | Purpose |
|---|---|---|---|---:|---|
| `0x01` | `SESSION_HELLO` | JSON | `0` | `16 KiB` | Opening handshake & chunk negotiation |
| `0x02` | `SESSION_ACK` | JSON | `0` | `16 KiB` | Handshake response, negotiated chunk, `receive_ready` |
| `0x03` | `PING` | Binary | `0` | `64 B` | Keepalive |
| `0x04` | `PONG` | Binary | `0` | `64 B` | Keepalive reply |
| `0x05` | `SESSION_CLOSE` | JSON | `0` | `4 KiB` | Graceful close |
| `0x10` | `TRANSFER_OFFER` | JSON | `>= 1` | `64 KiB` | Transfer metadata, `manifest_sha256`, inline files or `manifest_pages` |
| `0x11` | `MANIFEST_PAGE` | JSON | `>= 1` | `64 KiB` | Paginated file entries (max `100` pages / `2 MiB` / `2,000` files) |
| `0x12` | `TRANSFER_DECISION` | JSON | `>= 1` | `8 KiB` | Accept/Reject, `initial_window_bytes`, `resume_token`, `resume_expires_unix` |
| `0x13` | `TRANSFER_CANCEL` | JSON | `>= 1` | `4 KiB` | Cancellation or pause (`keep_partial_for_resume: true|false`) |
| `0x14` | `TRANSFER_COMPLETE` | JSON | `>= 1` | `8 KiB` | Batch completion + `transfer_sha256` |
| `0x15` | `TRANSFER_COMPLETE_ACK` | JSON | `>= 1` | `4 KiB` | Verified batch commit confirmation |
| `0x20` | `FILE_START` | JSON | `>= 1` | `4 KiB` | Starts/resumes one file (`file_index`, `start_offset`, `size_bytes`) |
| `0x21` | `FILE_CHUNK` | Binary | `>= 1` | `12 + chunk` | `[u32 BE file_index][u64 BE byte_offset][raw bytes]` |
| `0x22` | `FILE_DONE` | JSON | `>= 1` | `4 KiB` | Per-file completion (`file_index`, `bytes_sent`, `sha256`) |
| `0x23` | `FILE_VERIFIED` | JSON | `>= 1` | `4 KiB` | Receiver SHA-256 + atomic commit confirmation |
| `0x24` | `WINDOW_UPDATE` | Binary | `>= 1` | `4 B` | `[u32 BE credit_bytes]` (> 0) |
| `0x30` | `RESUME_REQUEST` | JSON | `>= 1` | `8 KiB` | Resume request with `resume_token`, `manifest_sha256`, `file_index`, `expected_size_bytes` |
| `0x31` | `RESUME_ACCEPT` | JSON | `>= 1` | `8 KiB` | Receiver grants `resume_offset`, `prefix_sha256`, `initial_window_bytes` |
| `0x32` | `RESUME_REJECT` | JSON | `>= 1` | `8 KiB` | Receiver denies resume with structured `error_code` |
| `0x33` | `RESUME_STATUS` | JSON | `>= 1` | `8 KiB` | Sender confirms local source `prefix_matched` before streaming |
| `0x34` | `RESUME_COMPLETE` | JSON | `>= 1` | `8 KiB` | Receiver confirms resumed transfer verified & committed |
| `0x7F` | `ERROR` | JSON | `0` or `>= 1` | `8 KiB` | Structured fatal/stream error |

---

## 4. Chunk Negotiation, Flow Control & Integrity

- **Chunk size:** Negotiated in `64 KiB ..= 256 KiB` via `min(client_pref, server_pref)` clamped to the overlapping `[min, max]` range. The protocol floor/fallback default is `64 KiB`; Ferrash `v2.1.1+` peers advertise `preferred_chunk_bytes = 128 KiB` so `v2.1.1 ↔ v2.1.1` transfers negotiate **`128 KiB`** automatically while remaining backward compatible with `64 KiB` peers.
- **Credit-based backpressure:** `initial_window_bytes = 2 MiB`, `MAX_CREDIT_WINDOW = 4 MiB`. Receiver replenishes credits via `WINDOW_UPDATE` as chunks are flushed to disk. Senders reject zero-byte credits and bound tiny-credit loops and credit-wait deadlines.
- **Canonical manifest digest (`manifest_sha256`):** `SHA-256` over UTF-8 lines `"{index}\t{relative_path_or_name}\t{size_bytes}\n"` sorted by `index`.
- **Per-file & batch integrity:** Receiver writes into an unpredictable `.ferrash-<uuid>.part` temporary file opened with `create_new` / `O_EXCL` (or `MediaStore` `IS_PENDING = 1` when direct streaming is used for non-resumable Android Downloads), verifies exact byte count and full SHA-256, syncs and re-validates parent containment right before atomic commit, and only then sends `FILE_VERIFIED(ok=true)`.
- **Path & device-name safety:** Both platforms validate filenames (`<= 200` Unicode scalar values) and relative paths (`<= 240` Unicode scalar values, depth `<= 20`), reject traversal (`..`), internal staging names (`.ferrash-*.part`), Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0..9`, `LPT0..9`), Unicode BiDi/zero-width spoofing chars (`U+202E`, `U+200B`, etc.) in both filenames and device names, non-ASCII whitespace (NBSP `U+00A0`, etc.), duplicate/case-only/NFC-NFD/file-vs-directory manifest collisions before approval, and symlink/junction escapes.

---

## 5. Authenticated Resume & Pause (`0x30`–`0x34`)

- **Composite key:** Active transfers and persisted resume sessions are keyed by `(authenticated_peer_fingerprint, transfer_id)` — never by untrusted `transfer_id` alone.
- **Token:** 256-bit CSPRNG hex string bound to `(peer_fp, transfer_id, manifest_sha256, expires_at_unix = created + 86400s)`, compared in constant time, never logged.
- **Pause:** Sender transmits `TRANSFER_CANCEL` with `keep_partial_for_resume = true`; receiver flushes `.part` and preserves the resume session.
- **Resume flow:** `RESUME_REQUEST` → receiver validates peer trust/token/TTL/lock and hashes `.part[0..offset)` → `RESUME_ACCEPT(resume_offset, prefix_sha256)` → sender verifies source file size & local `SHA-256(source[0..offset))` → `RESUME_STATUS(prefix_matched=true)` → `FILE_START(start_offset=offset)` → remaining `FILE_CHUNK`s → `FILE_DONE(full_sha256)` → `FILE_VERIFIED` → `RESUME_COMPLETE`.
- If `prefix_matched == false` or `.part` is missing/corrupted/expired, the resume is rejected with a specific error code (`E5003`/`E5005`/`E5006`/`E5007`) and stale `.part` data is discarded.

---

## 6. Hard Resource Limits & Error Codes

| Resource / Timeout | Limit |
|---|---|
| Max incoming TCP / TLS handshakes / per-IP | `16` / `8` / `4` |
| Max pending approvals / active transfers | `8` / default **`3` on Windows**, **`4` on Android** (configurable `1..=8`; enforced identically for v1 and v2) |
| Max files / manifest pages / manifest size | `2,000` (v2; `500` on legacy v1) / `100` / `2 MiB` |
| Max file size per entry | `1 PiB` (`2^50` bytes), checked arithmetic with no wrap |
| Resume TTL / max retained sessions | `24 hours` / `16` (all loaded records re-validated before disk access) |
| Connect / handshake / idle / manifest / approval / I/O / progress window / TLS shutdown | `4s` / `4s` / `60s` *(absolute command deadline, not reset by PING)* / `30s` / `120s` / `15s` / `16 KiB per 15s` / `1s` |

Error code ranges:
- `1001–1003`: TCP transport (`CONN_REFUSED`, `CONN_TIMEOUT`, `HOST_UNREACHABLE`)
- `2001–2005`: TLS & identity (`TLS_HANDSHAKE_FAILED`, `FINGERPRINT_MISMATCH`, `AUTH_FAILED`, `TRUST_REVOKED`, `CERT_EXPIRED_OR_NOT_YET_VALID`)
- `3001–3007`: Protocol & session (`UNSUPPORTED_VERSION`, `MALFORMED_FRAME`, `UNEXPECTED_MESSAGE`, `RECEIVER_UNAVAILABLE`, `DUPLICATE_TRANSFER`, `RECEIVER_REJECTED`, `APPROVAL_TIMEOUT`)
- `4001–4003`: Storage (`INSUFFICIENT_STORAGE`, `INVALID_PATH_OR_FILENAME`, `STORAGE_IO_ERROR`)
- `5001–5007`: Integrity & resume (`INTEGRITY_MISMATCH`, `TRANSFER_INTERRUPTED`, `RESUME_TOKEN_INVALID`, `RESUME_IN_PROGRESS`, `RESUME_EXPIRED`, `RESUME_MANIFEST_MISMATCH`, `RESUME_PREFIX_MISMATCH`)

---

## 7. Legacy Protocol v1 Compatibility Appendix

Legacy peers (v1.0–v1.2, without ALPN `ferrash/2`) use a 5-byte header (`[frame_tag: 1B][payload_len: u32 BE]`, `0x01 = JSON <= 16 KiB`, `0x02 = raw chunk <= 64 KiB`) and JSON messages `Hello` → `HelloAck` → `TransferOffer` → `TransferDecision` → `FileStart` → chunks → `FileDone` → `FileVerified` → `TransferComplete`. Resumable transfers and manifest pagination are only used on negotiated `ferrash/2` connections; v2 frames are never sent to v1 peers.
