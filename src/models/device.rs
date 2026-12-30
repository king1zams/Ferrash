use crate::config::PROTOCOL_VERSION;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Jenis sistem operasi / perangkat yang terdeteksi di jaringan lokal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    Windows,
    Android,
    Other,
}

impl DeviceType {
    /// Nama perangkat yang konsisten dan profesional untuk ditampilkan di UI.
    pub fn label(self) -> &'static str {
        match self {
            DeviceType::Windows => "Windows",
            DeviceType::Android => "Android",
            DeviceType::Other => "Perangkat lain",
        }
    }

    /// Kode teks ringkas untuk TXT record mDNS dan payload JSON lintas platform.
    pub fn as_protocol_str(self) -> &'static str {
        match self {
            DeviceType::Windows => "windows",
            DeviceType::Android => "android",
            DeviceType::Other => "other",
        }
    }

    /// Mengubah string dari mDNS TXT record menjadi `DeviceType` secara aman.
    pub fn from_protocol_str(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "windows" | "win" => DeviceType::Windows,
            "android" => DeviceType::Android,
            _ => DeviceType::Other,
        }
    }
}

/// Status koneksi perangkat pada jaringan lokal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionStatus {
    /// Ditemukan di LAN melalui mDNS, belum melakukan handshake koneksi.
    Discovered,
    /// Sedang membuka koneksi TCP dan melakukan handshake protokol.
    Connecting,
    /// Handshake protokol Ferrash berhasil.
    Connected,
    /// Koneksi gagal, terputus, atau perangkat tidak lagi tersedia di LAN.
    Disconnected,
}

impl ConnectionStatus {
    pub fn label(self) -> &'static str {
        match self {
            ConnectionStatus::Discovered => "Tersedia",
            ConnectionStatus::Connecting => "Menghubungkan",
            ConnectionStatus::Connected => "Terhubung",
            ConnectionStatus::Disconnected => "Terputus",
        }
    }
}

fn default_receive_ready() -> bool {
    true
}

/// Informasi lengkap tentang satu perangkat (baik komputer ini maupun perangkat sekitar).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub device_type: DeviceType,
    pub ip_address: String,
    /// Ordered candidate IP addresses (IPv4 + IPv6) retained from discovery for fallback.
    #[serde(default)]
    pub candidate_ips: Vec<String>,
    pub port: u16,
    pub protocol_version: String,
    pub status: ConnectionStatus,
    /// Menandai perangkat yang ditambahkan lewat koneksi manual IP:Port.
    #[serde(default)]
    pub is_manual: bool,
    /// Nama layanan lengkap mDNS (untuk melacak event `ServiceRemoved`).
    #[serde(default)]
    pub mdns_fullname: Option<String>,
    /// Pesan error terakhir jika percobaan koneksi gagal.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Fingerprint SHA-256 sertifikat TLS peer (TOFU pinning & verifikasi visual).
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
    /// Non-authoritative readiness hint from mDNS TXT (`ready=1|0`).
    #[serde(default = "default_receive_ready")]
    pub receive_ready: bool,
}

impl Device {
    /// Format alamat `IP:Port` untuk ditampilkan secara ringkas.
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.ip_address, self.port)
    }

    /// Returns all known destination candidate IPs, starting with `ip_address` and deduplicated.
    pub fn all_candidate_ips(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.ip_address.trim().is_empty() {
            out.push(self.ip_address.clone());
        }
        for ip in &self.candidate_ips {
            if !ip.trim().is_empty() && !out.iter().any(|existing| existing == ip) {
                out.push(ip.clone());
            }
        }
        out
    }
}

/// Mendeteksi alamat IPv4 lokal utama Windows untuk ditampilkan pada "This device".
pub fn detect_local_ipv4() -> Option<String> {
    if let Ok(IpAddr::V4(v4)) = local_ip_address::local_ip() {
        if !v4.is_loopback() {
            return Some(v4.to_string());
        }
    }

    if let Ok(interfaces) = local_ip_address::list_afinet_netifas() {
        for (_name, ip) in interfaces {
            if let IpAddr::V4(v4) = ip {
                if !v4.is_loopback() && !v4.is_link_local() {
                    return Some(v4.to_string());
                }
            }
        }
    }

    None
}

/// Membentuk informasi perangkat lokal nyata dari konfigurasi dan IP lokal yang terdeteksi.
pub fn build_local_device(id: &str, name: &str, port: u16, local_ip: Option<&str>) -> Device {
    Device {
        id: id.to_string(),
        name: name.to_string(),
        device_type: DeviceType::Windows,
        ip_address: local_ip.unwrap_or("Tidak terhubung").to_string(),
        candidate_ips: local_ip.map(|ip| vec![ip.to_string()]).unwrap_or_default(),
        port,
        protocol_version: PROTOCOL_VERSION.to_string(),
        status: if local_ip.is_some() {
            ConnectionStatus::Connected
        } else {
            ConnectionStatus::Disconnected
        },
        is_manual: false,
        mdns_fullname: None,
        last_error: None,
        cert_fingerprint: None,
        receive_ready: true,
    }
}

/// Helper preview untuk pengujian unit atau referensi cepat.
pub fn sample_local_device(name: &str, port: u16) -> Device {
    build_local_device("local-win-preview-01", name, port, Some("192.168.1.10"))
}
