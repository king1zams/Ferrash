use crate::models::device::DeviceType;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Nama resmi aplikasi.
pub const APP_NAME: &str = "Ferrash";
/// Versi aplikasi diambil langsung dari Cargo.toml agar selalu sinkron.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Port jaringan bawaan yang dipakai aplikasi untuk menerima koneksi Ferrash.
pub const DEFAULT_PORT: u16 = 53317;
/// Batas port terendah yang aman untuk aplikasi pengguna (bukan port sistem).
pub const MIN_USER_PORT: u16 = 1024;
/// Versi protokol komunikasi (disiapkan untuk kompatibilitas Windows & Android).
pub const PROTOCOL_VERSION: &str = "1.0";

/// Pilihan tema tampilan aplikasi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Dark,
    Light,
    System,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Dark => "Gelap",
            ThemeMode::Light => "Terang",
            ThemeMode::System => "Ikuti sistem",
        }
    }
}

/// Perilaku saat menerima file dengan nama yang sudah ada di folder tujuan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileConflictBehavior {
    Ask,
    Rename,
    Replace,
    Skip,
}

impl FileConflictBehavior {
    pub fn label(self) -> &'static str {
        match self {
            FileConflictBehavior::Ask => "Tanyakan setiap kali",
            FileConflictBehavior::Rename => "Simpan keduanya",
            FileConflictBehavior::Replace => "Ganti file lama",
            FileConflictBehavior::Skip => "Lewati file sama",
        }
    }
}

/// Pilihan bahasa antarmuka.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppLanguage {
    #[default]
    Indonesian,
    English,
}

impl AppLanguage {
    pub fn label(self) -> &'static str {
        match self {
            AppLanguage::Indonesian => "Bahasa Indonesia",
            AppLanguage::English => "English",
        }
    }
}

/// Hasil verifikasi identitas kriptografis peer terhadap daftar Perangkat tepercaya.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustCheckResult {
    /// Peer dikenal di `trusted_devices` dan fingerprint TLS-nya cocok 100%.
    Trusted,
    /// Peer belum ada di daftar `trusted_devices` (termasuk perangkat yang baru dicabut).
    Untrusted,
    /// `device_id` terdaftar di `trusted_devices`, tetapi sertifikat TLS yang disajikan BERBEDA!
    FingerprintMismatch {
        expected: String,
        actual: Option<String>,
    },
}

/// Hasil pemuatan konfigurasi persisten dari disk tanpa menimpa file korup secara diam-diam.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AppConfig,
    /// Diisi jika file konfigurasi yang ada korup / tidak terbaca (file asli dicadangkan, tidak ditimpa diam-diam).
    pub storage_warning: Option<String>,
}

/// Perangkat tepercaya yang diautentikasi lewat pairing sertifikat TLS 1.3.
/// Tidak pernah hanya mengandalkan nama perangkat atau alamat IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    /// Identitas stabil perangkat (`device_id`).
    pub device_id: String,
    /// Nama perangkat terakhir yang diketahui (hanya untuk tampilan).
    pub device_name: String,
    /// Jenis perangkat (Windows / Android / Other).
    pub device_type: DeviceType,
    /// Fingerprint SHA-256 sertifikat TLS (64 karakter hex) yang telah diverifikasi kriptografis.
    pub cert_fingerprint: String,
}

impl TrustedDevice {
    /// Memeriksa apakah identitas peer yang diautentikasi TLS cocok dengan perangkat tepercaya ini.
    pub fn matches_authenticated(&self, sender_id: &str, authenticated_fp: Option<&str>) -> bool {
        let Some(fp) = authenticated_fp else {
            return false;
        };
        if self.device_id.is_empty() || self.cert_fingerprint.len() != 64 || fp.len() != 64 {
            return false;
        }
        self.device_id == sender_id && self.cert_fingerprint.eq_ignore_ascii_case(fp)
    }

    /// Kode verifikasi singkat `XXXX-XXXX` untuk ditampilkan di daftar Perangkat tepercaya.
    pub fn short_code(&self) -> String {
        crate::network::tls::format_short_fingerprint(&self.cert_fingerprint)
    }

    /// Fingerprint SHA-256 penuh terformat untuk dialog verifikasi pairing.
    pub fn full_fingerprint_formatted(&self) -> String {
        crate::network::tls::format_full_fingerprint(&self.cert_fingerprint)
    }
}

/// Konfigurasi utama aplikasi Ferrash yang disimpan persisten di disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Identitas unik stabil perangkat ini di jaringan lokal (UUID v4).
    pub device_id: String,
    /// Nama perangkat yang terlihat oleh perangkat lain di jaringan lokal.
    pub device_name: String,
    /// Folder tujuan untuk menyimpan file yang diterima.
    pub receive_folder: PathBuf,
    /// Tema aktif saat ini (Dark mode sebagai default).
    pub theme: ThemeMode,
    /// Port TCP yang digunakan untuk menerima koneksi transfer.
    pub port: u16,
    /// Apakah aplikasi dijalankan otomatis saat Windows login.
    pub launch_on_startup: bool,
    /// Pilihan bahasa antarmuka (Bahasa Indonesia sebagai default).
    pub language: AppLanguage,
    /// Strategi saat nama file yang diterima sudah ada di disk.
    pub conflict_behavior: FileConflictBehavior,
    /// Batas jumlah transfer paralel maksimum (1..=8).
    pub max_concurrent_transfers: u8,
    /// Apakah auto-discovery perangkat lokal (mDNS) diaktifkan.
    pub discovery_enabled: bool,
    /// Apakah perangkat saat ini bersedia menerima permintaan file masuk.
    pub receive_ready: bool,
    /// Penerimaan otomatis untuk perangkat tepercaya (OFF secara default demi keamanan).
    pub auto_accept_enabled: bool,
    /// Daftar perangkat tepercaya yang diautentikasi lewat pairing sertifikat TLS.
    pub trusted_devices: Vec<TrustedDevice>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            device_id: Uuid::new_v4().to_string(),
            device_name: detect_default_device_name(),
            receive_folder: detect_default_receive_folder(),
            theme: ThemeMode::Dark,
            port: DEFAULT_PORT,
            launch_on_startup: false,
            language: AppLanguage::Indonesian,
            conflict_behavior: FileConflictBehavior::Ask,
            max_concurrent_transfers: 3,
            discovery_enabled: true,
            receive_ready: true,
            auto_accept_enabled: false,
            trusted_devices: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Memeriksa apakah nomor port berada pada rentang yang valid untuk aplikasi pengguna.
    pub fn is_valid_port(port: u16) -> bool {
        port >= MIN_USER_PORT
    }

    /// Direktori penyimpanan konfigurasi & identitas perangkat (`%APPDATA%\Ferrash`).
    pub fn app_data_dir() -> PathBuf {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join(APP_NAME);
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".ferrash");
            }
        }
        PathBuf::from(".ferrash")
    }

    /// Path file konfigurasi JSON standar.
    pub fn default_config_path() -> PathBuf {
        Self::app_data_dir().join("config.json")
    }

    /// Memuat konfigurasi dari disk jika ada, atau membuat default pada first launch.
    /// Jika `config.json` sudah ada tetapi korup, file asli dicadangkan ke `.corrupted.bak`
    /// dan warning dikembalikan — tidak pernah menimpa diam-diam.
    pub fn load_or_default_checked() -> LoadedConfig {
        let path = Self::default_config_path();
        if path.exists() {
            match Self::load_from_path(&path) {
                Ok(cfg) => {
                    return LoadedConfig {
                        config: cfg,
                        storage_warning: None,
                    };
                }
                Err(err) => {
                    let backup = path.with_extension("json.corrupted.bak");
                    let _ = std::fs::copy(&path, &backup);
                    return LoadedConfig {
                        config: Self::default(),
                        storage_warning: Some(format!(
                            "Existing config was unreadable ({err}); original preserved at {}",
                            backup.display()
                        )),
                    };
                }
            }
        }
        let fresh = Self::default();
        let _ = fresh.save_to_path(&path);
        LoadedConfig {
            config: fresh,
            storage_warning: None,
        }
    }

    /// Memuat konfigurasi dari disk jika ada, atau membuat default dan menyimpannya agar `device_id` stabil.
    pub fn load_or_default() -> Self {
        Self::load_or_default_checked().config
    }

    /// Memuat konfigurasi dari `path` tertentu; jika file sudah ada tapi korup, mengembalikan `Err`
    /// tanpa menimpa file yang ada di disk.
    pub fn load_or_create_at(path: &Path) -> Result<Self, String> {
        if path.exists() {
            return Self::load_from_path(path);
        }
        let fresh = Self::default();
        fresh.save_to_path(path)?;
        Ok(fresh)
    }

    /// Memuat konfigurasi dari path tertentu dengan sanitasi batas aman.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("Failed to read config: {e}"))?;
        let mut cfg: Self =
            serde_json::from_str(&raw).map_err(|e| format!("Failed to parse config: {e}"))?;
        if cfg.device_id.trim().is_empty() {
            cfg.device_id = Uuid::new_v4().to_string();
        }
        if cfg.device_name.trim().is_empty() {
            cfg.device_name = detect_default_device_name();
        }
        if !Self::is_valid_port(cfg.port) {
            cfg.port = DEFAULT_PORT;
        }
        cfg.max_concurrent_transfers = cfg.max_concurrent_transfers.clamp(1, 8);
        cfg.trusted_devices
            .retain(|d| !d.device_id.is_empty() && d.cert_fingerprint.len() == 64);
        Ok(cfg)
    }

    /// Menyimpan konfigurasi ke file standar `%APPDATA%\Ferrash\config.json`.
    pub fn save(&self) -> Result<(), String> {
        self.save_to_path(&Self::default_config_path())
    }

    /// Menyimpan konfigurasi secara atomik (tulis temp -> rename) agar file tidak korup.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| format!("Failed to write temp config: {e}"))?;
        if let Err(err) = std::fs::rename(&tmp, path) {
            // Fallback di Windows bila target terkunci sesaat
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)
                .map_err(|_| format!("Failed to save config file: {err}"))?;
        }
        Ok(())
    }

    /// Mengembalikan fingerprint SHA-256 yang dipin untuk `device_id` jika perangkat ini dipercaya.
    pub fn pinned_fingerprint_for(&self, device_id: &str) -> Option<String> {
        self.trusted_devices
            .iter()
            .find(|d| d.device_id == device_id && d.cert_fingerprint.len() == 64)
            .map(|d| d.cert_fingerprint.clone())
    }

    /// Memverifikasi identitas terautentikasi TLS peer terhadap daftar `trusted_devices`.
    /// Membedakan perangkat tepercaya, belum dipercaya, dan **ketidakcocokan fingerprint** (potensi MITM/spoofing).
    pub fn verify_trusted_identity(
        &self,
        device_id: &str,
        authenticated_fp: Option<&str>,
    ) -> TrustCheckResult {
        let Some(entry) = self
            .trusted_devices
            .iter()
            .find(|d| d.device_id == device_id)
        else {
            return TrustCheckResult::Untrusted;
        };

        match authenticated_fp {
            Some(fp)
                if fp.len() == 64 && entry.cert_fingerprint.eq_ignore_ascii_case(fp) =>
            {
                TrustCheckResult::Trusted
            }
            actual => TrustCheckResult::FingerprintMismatch {
                expected: entry.cert_fingerprint.clone(),
                actual: actual.map(|s| s.to_string()),
            },
        }
    }

    /// Memeriksa apakah pengirim termasuk Perangkat tepercaya berdasarkan identitas TLS terautentikasi.
    pub fn is_trusted_authenticated(
        &self,
        sender_id: &str,
        authenticated_fp: Option<&str>,
    ) -> bool {
        matches!(
            self.verify_trusted_identity(sender_id, authenticated_fp),
            TrustCheckResult::Trusted
        )
    }

    /// Memeriksa apakah sebuah `device_id` dengan `cert_fingerprint` tertentu sudah dipercaya.
    pub fn is_device_trusted(&self, device_id: &str, cert_fingerprint: Option<&str>) -> bool {
        self.is_trusted_authenticated(device_id, cert_fingerprint)
    }

    /// Menambahkan atau memperbarui perangkat tepercaya (wajib memiliki fingerprint 64-hex valid).
    pub fn trust_device(&mut self, entry: TrustedDevice) -> bool {
        if entry.device_id.trim().is_empty()
            || entry.cert_fingerprint.len() != 64
            || !entry
                .cert_fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            return false;
        }
        self.trusted_devices.retain(|d| {
            d.device_id != entry.device_id
                && !d
                    .cert_fingerprint
                    .eq_ignore_ascii_case(&entry.cert_fingerprint)
        });
        self.trusted_devices.insert(0, entry);
        true
    }

    /// Menghapus perangkat dari daftar Perangkat tepercaya dan mengembalikan namanya jika ada.
    pub fn remove_trusted_device(&mut self, device_id: &str) -> Option<TrustedDevice> {
        let pos = self
            .trusted_devices
            .iter()
            .position(|d| d.device_id == device_id)?;
        Some(self.trusted_devices.remove(pos))
    }
}

/// Mengambil nama komputer Windows dari environment variable tanpa memakai `unwrap()`.
fn detect_default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Windows-PC".to_string())
}

/// Menentukan folder penerimaan bawaan di dalam folder Downloads milik pengguna.
fn detect_default_receive_folder() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile).join("Downloads").join(APP_NAME);
        }
    }

    PathBuf::from("Downloads").join(APP_NAME)
}
