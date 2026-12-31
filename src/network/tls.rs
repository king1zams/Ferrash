//! Lapisan enkripsi transport standar (TLS 1.3) untuk Ferrash menggunakan `rustls` + `tokio-rustls` + `rcgen`.
//!
//! Fitur keamanan:
//! - Menggunakan TLS 1.3 wajib (`rustls` + `aws_lc_rs`), tanpa fallback/downgrade ke TLS 1.2 atau plaintext.
//! - Identitas perangkat (ECDSA P-256 + X.509 self-signed) dibuat sekali dan dipersistensikan secara atomik.
//! - Tidak pernah menimpa identitas yang sudah ada secara diam-diam jika file korup atau tidak dapat diakses.
//! - Mendukung optional mutual TLS (client auth) sehingga server dapat mengautentikasi identitas
//!   kriptografis pengirim secara langsung pada layer TLS untuk Trusted Devices & Auto Accept.

use crate::network::protocol_v2::{ALPN_V1, ALPN_V2};
use crate::storage::win_security::{
    apply_owner_only_acl, atomic_commit_file, dpapi_protect, dpapi_unprotect, wipe_bytes,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

static CRYPTO_INIT: Once = Once::new();

pub const IDENTITY_CERT_FILE: &str = "identity_cert.der";
pub const IDENTITY_KEY_FILE: &str = "identity_key.der";
pub const IDENTITY_KEY_DPAPI_FILE: &str = "identity_key.dpapi";
/// Default certificate lifetime for generated identities (5 years).
pub const DEFAULT_CERT_VALIDITY_DAYS: u64 = 5 * 365;

/// Memastikan crypto provider `aws_lc_rs` untuk `rustls` terpasang sekali per proses.
pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Error terstruktur untuk penyimpanan identitas TLS persisten.
/// Memisahkan kasus file hilang sebagian, korup, atau tidak dapat diakses agar tidak pernah ditimpa diam-diam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityStorageError {
    PartialIdentity(String),
    Corrupted(String),
    Inaccessible(String),
    GenerationFailed(String),
}

impl fmt::Display for IdentityStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartialIdentity(msg) => write!(f, "Incomplete TLS identity storage: {msg}"),
            Self::Corrupted(msg) => write!(f, "Corrupted TLS identity material: {msg}"),
            Self::Inaccessible(msg) => write!(f, "TLS identity storage inaccessible: {msg}"),
            Self::GenerationFailed(msg) => write!(f, "TLS identity generation failed: {msg}"),
        }
    }
}

impl std::error::Error for IdentityStorageError {}

/// Identitas TLS lokal (sertifikat self-signed X.509 + kunci privat + `TlsAcceptor` + SHA-256 fingerprint).
#[derive(Clone)]
pub struct TlsIdentity {
    pub acceptor: TlsAcceptor,
    pub fingerprint_hex: String,
    pub short_code: String,
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl TlsIdentity {
    /// Memuat identitas TLS persisten dari `storage_dir` jika tersedia, atau membuat & menyimpannya sekali.
    ///
    /// Aturan keamanan:
    /// - Jika kedua file tidak ada (first launch): buat identitas baru dan simpan secara atomik.
    /// - Jika hanya salah satu file ada, tidak dapat dibaca, atau korup: kembalikan error terstruktur
    ///   dan **jangan pernah** menimpa file yang ada secara diam-diam.
    pub fn load_or_generate(
        device_id: &str,
        storage_dir: &Path,
    ) -> Result<Self, IdentityStorageError> {
        let cert_path = storage_dir.join(IDENTITY_CERT_FILE);
        let dpapi_key_path = storage_dir.join(IDENTITY_KEY_DPAPI_FILE);
        let legacy_key_path = storage_dir.join(IDENTITY_KEY_FILE);

        let cert_exists = cert_path.exists();
        let dpapi_exists = dpapi_key_path.exists();
        let legacy_exists = legacy_key_path.exists();
        let any_key_exists = dpapi_exists || legacy_exists;

        match (cert_exists, any_key_exists) {
            (true, true) => {
                let cert_der = std::fs::read(&cert_path).map_err(|e| {
                    IdentityStorageError::Inaccessible(format!(
                        "Cannot read {}: {e}",
                        cert_path.display()
                    ))
                })?;

                let key_der = if dpapi_exists {
                    let encrypted = std::fs::read(&dpapi_key_path).map_err(|e| {
                        IdentityStorageError::Inaccessible(format!(
                            "Cannot read {}: {e}",
                            dpapi_key_path.display()
                        ))
                    })?;
                    dpapi_unprotect(&encrypted).map_err(IdentityStorageError::Corrupted)?
                } else {
                    // Legacy v1 unencrypted identity_key.der: load, verify, then migrate safely to DPAPI.
                    let raw = std::fs::read(&legacy_key_path).map_err(|e| {
                        IdentityStorageError::Inaccessible(format!(
                            "Cannot read {}: {e}",
                            legacy_key_path.display()
                        ))
                    })?;
                    let identity = Self::from_der(cert_der.clone(), raw.clone())
                        .map_err(IdentityStorageError::Corrupted)?;

                    // Safe one-time migration: write DPAPI blob, verify round-trip decrypt matches,
                    // then remove legacy raw DER only after verification succeeds.
                    if let Ok(protected) = dpapi_protect(&raw) {
                        if write_key_file_atomic(&dpapi_key_path, &protected).is_ok() {
                            if let Ok(round_trip) = std::fs::read(&dpapi_key_path)
                                .ok()
                                .and_then(|b| dpapi_unprotect(&b).ok())
                                .ok_or(())
                            {
                                if round_trip == raw {
                                    let _ = std::fs::remove_file(&legacy_key_path);
                                }
                            }
                        }
                    }
                    return Ok(identity);
                };

                Self::from_der(cert_der, key_der).map_err(IdentityStorageError::Corrupted)
            }
            (true, false) | (false, true) => Err(IdentityStorageError::PartialIdentity(
                "Only one of identity_cert.der or identity key file exists. Refusing to silently regenerate identity."
                    .to_string(),
            )),
            (false, false) => {
                let generated =
                    Self::generate(device_id).map_err(IdentityStorageError::GenerationFailed)?;
                persist_identity_atomic(storage_dir, &generated.cert_der, &generated.key_der)?;
                Ok(generated)
            }
        }
    }

    /// Secara eksplisit membuat ulang identitas TLS hanya atas permintaan pemulihan pengguna.
    /// File lama yang korup dicadangkan terlebih dahulu sebelum identitas baru ditulis.
    pub fn reset_and_regenerate(
        device_id: &str,
        storage_dir: &Path,
    ) -> Result<Self, IdentityStorageError> {
        let cert_path = storage_dir.join(IDENTITY_CERT_FILE);
        let dpapi_path = storage_dir.join(IDENTITY_KEY_DPAPI_FILE);
        let key_path = storage_dir.join(IDENTITY_KEY_FILE);
        if cert_path.exists() {
            let _ = std::fs::rename(&cert_path, storage_dir.join("identity_cert.der.bak"));
        }
        if dpapi_path.exists() {
            let _ = std::fs::rename(&dpapi_path, storage_dir.join("identity_key.dpapi.bak"));
        }
        if key_path.exists() {
            let _ = std::fs::rename(&key_path, storage_dir.join("identity_key.der.bak"));
        }
        let generated =
            Self::generate(device_id).map_err(IdentityStorageError::GenerationFailed)?;
        persist_identity_atomic(storage_dir, &generated.cert_der, &generated.key_der)?;
        Ok(generated)
    }

    /// Menghasilkan sertifikat self-signed ECDSA P-256 baru dengan masa berlaku standar 5 tahun.
    pub fn generate(device_id: &str) -> Result<Self, String> {
        let now = SystemTime::now();
        let not_before = now
            .checked_sub(Duration::from_secs(24 * 60 * 60))
            .unwrap_or(UNIX_EPOCH);
        let not_after = now + Duration::from_secs(DEFAULT_CERT_VALIDITY_DAYS * 24 * 60 * 60);
        Self::generate_with_validity(device_id, not_before, not_after)
    }

    /// Menghasilkan sertifikat ECDSA P-256 dengan jendela `not_before..=not_after` eksplisit
    /// (dipakai untuk standarisasi masa berlaku dan pengujian sertifikat kedaluwarsa/masa depan).
    pub fn generate_with_validity(
        device_id: &str,
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> Result<Self, String> {
        ensure_crypto_provider();

        let subject_alt_names = vec![
            "ferrash.local".to_string(),
            "localhost".to_string(),
            format!("{device_id}.ferrash.local"),
        ];

        let mut params = rcgen::CertificateParams::new(subject_alt_names)
            .map_err(|e| format!("Failed to construct TLS cert params: {e}"))?;
        params.not_before = not_before.into();
        params.not_after = not_after.into();

        let key_pair = rcgen::KeyPair::generate()
            .map_err(|e| format!("Failed to generate ECDSA keypair: {e}"))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("Failed to self-sign TLS certificate: {e}"))?;

        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        Self::from_der(cert_der, key_der)
    }

    /// Returns `(not_before_unix, not_after_unix)` parsed from this certificate's ASN.1 DER validity.
    pub fn validity_unix(&self) -> Result<(u64, u64), String> {
        parse_cert_validity_unix(&self.cert_der)
    }

    /// Returns `true` if this local certificate is expired or expires within `warn_days` days.
    pub fn expires_within_days(&self, warn_days: u64) -> bool {
        let Ok((_, not_after)) = self.validity_unix() else {
            return true;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now.saturating_add(warn_days.saturating_mul(86_400)) >= not_after
    }

    fn from_der(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<Self, String> {
        ensure_crypto_provider();
        if cert_der.is_empty() || key_der.is_empty() {
            return Err("Empty TLS certificate or key material.".to_string());
        }
        // Validate structural X.509 validity field upfront.
        let _ = parse_cert_validity_unix(&cert_der)?;

        let fingerprint_hex = compute_cert_fingerprint(&cert_der);
        let short_code = format_short_fingerprint(&fingerprint_hex);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_verifier = Arc::new(FerrashOptionalClientCertVerifier {
            provider: provider.clone(),
        });

        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("Failed to configure TLS 1.3 protocol: {e}"))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(cert_der.clone())],
                PrivateKeyDer::Pkcs8(key_der.clone().into()),
            )
            .map_err(|e| format!("Failed to build TLS server config: {e}"))?;

        // Advertise v2 first, then explicit v1; rustls continues to allow legacy v1 clients
        // that omit ALPN entirely (`alpn_protocol() == None`).
        server_config.alpn_protocols = vec![ALPN_V2.to_vec(), ALPN_V1.to_vec()];
        // Prefer full authenticated TLS 1.3 handshake on every connection (no ticket resumption).
        server_config.send_tls13_tickets = 0;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            fingerprint_hex,
            short_code,
            cert_der,
            key_der,
        })
    }
}

fn persist_identity_atomic(
    storage_dir: &Path,
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<(), IdentityStorageError> {
    std::fs::create_dir_all(storage_dir).map_err(|e| {
        IdentityStorageError::Inaccessible(format!(
            "Cannot create identity directory {}: {e}",
            storage_dir.display()
        ))
    })?;

    let mut protected = dpapi_protect(key_der).map_err(IdentityStorageError::Inaccessible)?;
    let cert_res = write_file_atomic(&storage_dir.join(IDENTITY_CERT_FILE), cert_der);
    let key_res = write_key_file_atomic(&storage_dir.join(IDENTITY_KEY_DPAPI_FILE), &protected);
    wipe_bytes(&mut protected);
    cert_res?;
    key_res?;
    Ok(())
}

fn write_key_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), IdentityStorageError> {
    write_file_atomic(target, bytes)?;
    let _ = apply_owner_only_acl(target);
    Ok(())
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), IdentityStorageError> {
    let tmp = target.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| {
        IdentityStorageError::Inaccessible(format!("Cannot write {}: {e}", tmp.display()))
    })?;

    let _ = apply_owner_only_acl(&tmp);

    if let Err(err) = atomic_commit_file(&tmp, target, true) {
        let _ = std::fs::remove_file(&tmp);
        return Err(IdentityStorageError::Inaccessible(format!(
            "Cannot finalize {}: {err}",
            target.display()
        )));
    }
    Ok(())
}

/// Menghitung fingerprint SHA-256 (64 karakter hex uppercase) dari sertifikat X.509 DER.
pub fn compute_cert_fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02X}");
    }
    hex
}

/// Mengubah fingerprint SHA-256 panjang menjadi kode verifikasi singkat `XXXX-XXXX` untuk UI.
pub fn format_short_fingerprint(fingerprint_hex: &str) -> String {
    let clean: String = fingerprint_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .take(8)
        .collect();
    if clean.len() == 8 {
        format!("{}-{}", &clean[..4], &clean[4..8])
    } else if clean.is_empty() {
        "UNVERIFIED".to_string()
    } else {
        clean
    }
}

/// Memformat fingerprint SHA-256 penuh (64 hex) menjadi grup 4 karakter yang mudah diverifikasi manual.
pub fn format_full_fingerprint(fingerprint_hex: &str) -> String {
    let clean: String = fingerprint_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() != 64 {
        return "UNVERIFIED".to_string();
    }
    let groups: Vec<&str> = clean.as_bytes().chunks(4).filter_map(|c| std::str::from_utf8(c).ok()).collect();
    if groups.len() == 16 {
        format!(
            "{}\n{}",
            groups[0..8].join(" "),
            groups[8..16].join(" ")
        )
    } else {
        groups.join(" ")
    }
}

/// Handle untuk membaca fingerprint sertifikat peer setelah TLS handshake selesai.
#[derive(Debug, Clone, Default)]
pub struct CapturedFingerprint {
    inner: Arc<Mutex<Option<String>>>,
}

impl CapturedFingerprint {
    pub fn get(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|guard| guard.clone())
    }

    fn set(&self, value: String) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(value);
        }
    }
}

/// Membangun `TlsConnector` (TLS 1.3) tanpa client cert (kompatibel dengan pengujian lama).
pub fn build_tls_connector(
    expected_fingerprint: Option<String>,
) -> Result<(TlsConnector, CapturedFingerprint), String> {
    build_tls_connector_with_client_auth(expected_fingerprint, None)
}

/// Generates a 256-bit cryptographically secure random token encoded as 64 lowercase hex chars.
pub fn generate_csprng_hex_256() -> String {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(a.as_bytes());
    bytes[16..].copy_from_slice(b.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Constant-time comparison for secret tokens / digests (prevents timing leaks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Membangun `TlsConnector` (TLS 1.3) dengan verifikasi tanda tangan + validasi tanggal sertifikat +
/// optional TOFU pin + optional client auth (tanpa ALPN untuk jalur v1 legacy).
pub fn build_tls_connector_with_client_auth(
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
) -> Result<(TlsConnector, CapturedFingerprint), String> {
    build_tls_connector_with_alpn(expected_fingerprint, client_identity, &[])
}

/// Membangun `TlsConnector` (TLS 1.3 penuh tanpa session resumption) dengan daftar ALPN eksplisit.
pub fn build_tls_connector_with_alpn(
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
    alpn_protocols: &[&[u8]],
) -> Result<(TlsConnector, CapturedFingerprint), String> {
    ensure_crypto_provider();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let captured = CapturedFingerprint::default();
    let verifier = Arc::new(FerrashServerCertVerifier {
        provider: provider.clone(),
        expected_fingerprint,
        captured: captured.clone(),
    });

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("Failed to configure TLS 1.3 client: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut client_config = if let Some(id) = client_identity {
        builder
            .with_client_auth_cert(
                vec![CertificateDer::from(id.cert_der.clone())],
                PrivateKeyDer::Pkcs8(id.key_der.clone().into()),
            )
            .map_err(|e| format!("Failed to attach TLS client certificate: {e}"))?
    } else {
        builder.with_no_client_auth()
    };

    client_config.resumption = Resumption::disabled();
    client_config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();

    Ok((TlsConnector::from(Arc::new(client_config)), captured))
}

/// ServerName standar untuk koneksi TLS P2P lokal Ferrash.
pub fn ferrash_server_name() -> Result<ServerName<'static>, String> {
    ServerName::try_from("ferrash.local").map_err(|e| format!("Invalid TLS server name: {e}"))
}

/// Verifier sertifikat klien opsional untuk jaringan LAN P2P Ferrash:
/// - Menawarkan client auth (`offer_client_auth = true`), namun tidak wajib (`client_auth_mandatory = false`)
///   agar koneksi manual / klien tanpa cert tetap bisa meminta persetujuan manual.
/// - Bila klien mengirim sertifikat, `rustls` memverifikasi tanda tangan kriptografis TLS 1.3
///   sehingga server dapat mempercayai `peer_certificates()` untuk Trusted Devices & Auto Accept.
#[derive(Debug)]
struct FerrashOptionalClientCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for FerrashOptionalClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(TlsError::General(
                "Client presented an empty TLS certificate.".to_string(),
            ));
        }
        verify_cert_time_validity(end_entity.as_ref(), now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifier sertifikat peer untuk jaringan LAN P2P Ferrash:
/// 1. Memastikan tanda tangan handshake TLS 1.3 valid secara kriptografis.
/// 2. Menghitung SHA-256 fingerprint sertifikat peer.
/// 3. Jika `expected_fingerprint` disediakan (peer dipercaya / sudah dipin), menolak jika berubah.
#[derive(Debug)]
struct FerrashServerCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_fingerprint: Option<String>,
    captured: CapturedFingerprint,
}

impl ServerCertVerifier for FerrashServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        verify_cert_time_validity(end_entity.as_ref(), now)?;
        let actual_fp = compute_cert_fingerprint(end_entity.as_ref());

        if let Some(expected) = &self.expected_fingerprint {
            if !expected.eq_ignore_ascii_case(&actual_fp) {
                return Err(TlsError::General(format!(
                    "TLS certificate fingerprint mismatch (possible MITM attack): expected {}, got {}",
                    format_short_fingerprint(expected),
                    format_short_fingerprint(&actual_fp)
                )));
            }
        }

        self.captured.set(actual_fp);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}


// ============================================================================
// Minimal, bounds-checked ASN.1 DER X.509v3 Validity (`notBefore` / `notAfter`) parser.
// Enforces certificate date validation (RFC 5280) without adding external x509 crates.
// ============================================================================

fn verify_cert_time_validity(cert_der: &[u8], now: UnixTime) -> Result<(), TlsError> {
    let (not_before, not_after) = parse_cert_validity_unix(cert_der)
        .map_err(|e| TlsError::General(format!("Invalid X.509 certificate validity: {e}")))?;
    let now_secs = now.as_secs();
    if now_secs < not_before {
        return Err(TlsError::General(
            "CERT_EXPIRED_OR_NOT_YET_VALID: peer certificate is not yet valid (notBefore in future)."
                .to_string(),
        ));
    }
    if now_secs > not_after {
        return Err(TlsError::General(
            "CERT_EXPIRED_OR_NOT_YET_VALID: peer certificate has expired (past notAfter)."
                .to_string(),
        ));
    }
    Ok(())
}

/// Parses `(not_before_unix_secs, not_after_unix_secs)` from a DER-encoded X.509 certificate.
pub fn parse_cert_validity_unix(cert_der: &[u8]) -> Result<(u64, u64), String> {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    let (tag, cert_body, _) = der_read_tlv(cert_der)?;
    if tag != 0x30 {
        return Err("certificate outer tag is not SEQUENCE".to_string());
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err("tbsCertificate tag is not SEQUENCE".to_string());
    }

    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber (INTEGER)
    let (ser_tag, _, rest) = der_read_tlv(tbs)?;
    if ser_tag != 0x02 {
        return Err("missing serialNumber INTEGER".to_string());
    }
    // signature AlgorithmIdentifier (SEQUENCE)
    let (alg_tag, _, rest) = der_read_tlv(rest)?;
    if alg_tag != 0x30 {
        return Err("missing signature AlgorithmIdentifier".to_string());
    }
    // issuer Name (SEQUENCE)
    let (iss_tag, _, rest) = der_read_tlv(rest)?;
    if iss_tag != 0x30 {
        return Err("missing issuer SEQUENCE".to_string());
    }
    // validity Validity (SEQUENCE { notBefore Time, notAfter Time })
    let (val_tag, val_body, _) = der_read_tlv(rest)?;
    if val_tag != 0x30 {
        return Err("missing validity SEQUENCE".to_string());
    }
    let (nb_tag, nb_bytes, rem) = der_read_tlv(val_body)?;
    let (na_tag, na_bytes, _) = der_read_tlv(rem)?;

    let not_before = parse_x509_time_unix(nb_tag, nb_bytes)?;
    let not_after = parse_x509_time_unix(na_tag, na_bytes)?;
    if not_before > not_after {
        return Err("certificate notBefore is after notAfter".to_string());
    }
    Ok((not_before, not_after))
}

fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if (first_len & 0x80) == 0 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid DER length octets".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_bytes] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_bytes)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER element extends past buffer".to_string());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_ascii_u32(bytes: &[u8]) -> Result<u32, String> {
    if bytes.is_empty() {
        return Err("empty numeric field".to_string());
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err("non-ASCII digit in X.509 time".to_string());
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u32))
            .ok_or_else(|| "numeric overflow in X.509 time".to_string())?;
    }
    Ok(val)
}

fn days_in_gregorian_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_x509_time_unix(tag: u8, bytes: &[u8]) -> Result<u64, String> {
    let (year, month, day, hour, min, sec): (i64, u32, u32, u32, u32, u32) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 00..=49 -> 2000..=2049, 50..=99 -> 1950..=1999)
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' || !bytes[..12].iter().all(u8::is_ascii_digit)
            {
                return Err("invalid UTCTime encoding".to_string());
            }
            let yy = parse_ascii_u32(&bytes[0..2])? as i64;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (
                year,
                parse_ascii_u32(&bytes[2..4])?,
                parse_ascii_u32(&bytes[4..6])?,
                parse_ascii_u32(&bytes[6..8])?,
                parse_ascii_u32(&bytes[8..10])?,
                parse_ascii_u32(&bytes[10..12])?,
            )
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.2)
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' || !bytes[..14].iter().all(u8::is_ascii_digit)
            {
                return Err("invalid GeneralizedTime encoding".to_string());
            }
            (
                parse_ascii_u32(&bytes[0..4])? as i64,
                parse_ascii_u32(&bytes[4..6])?,
                parse_ascii_u32(&bytes[6..8])?,
                parse_ascii_u32(&bytes[8..10])?,
                parse_ascii_u32(&bytes[10..12])?,
                parse_ascii_u32(&bytes[12..14])?,
            )
        }
        other => return Err(format!("unexpected X.509 time tag 0x{other:02X}")),
    };

    let max_day = days_in_gregorian_month(year, month);
    if !(1..=12).contains(&month)
        || max_day == 0
        || !(1..=max_day).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return Err("out-of-range X.509 calendar date or time".to_string());
    }

    // Howard Hinnant's civil-to-days algorithm (exact Gregorian calendar -> Unix epoch days).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + (doe as i64) - 719_468;
    if days_since_epoch < 0 {
        return Ok(0);
    }
    let total_secs = (days_since_epoch as u64)
        .saturating_mul(86_400)
        .saturating_add((hour as u64) * 3_600)
        .saturating_add((min as u64) * 60)
        .saturating_add(sec as u64);
    Ok(total_secs)
}
