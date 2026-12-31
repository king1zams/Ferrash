//! Penemuan perangkat jaringan lokal (mDNS / DNS-SD) menggunakan crate `mdns-sd`.
//!
//! Tanggung jawab:
//! - Mendaftarkan perangkat Ferrash ini di LAN pada layanan `_ferrash._tcp.local.`
//! - Mendengarkan perangkat Ferrash lain secara asynchronous tanpa memblokir UI thread
//! - Menyaring diri sendiri (`device_id` sama) dan memvalidasi metadata TXT record
//! - Melaporkan perangkat yang muncul (`ServiceResolved`) maupun yang menghilang (`ServiceRemoved`)

use crate::config::{AppConfig, PROTOCOL_VERSION};
use crate::models::device::{ConnectionStatus, Device, DeviceType};
use crate::network::errors::log_security_or_net;
use crate::network::connection::LocalIdentity;
use crate::network::protocol::{
    is_compatible_protocol, sanitize_device_name, validate_device_id, MDNS_SERVICE_TYPE,
};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::net::IpAddr;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};

/// Bounded discovery channel capacity to prevent mDNS flood memory exhaustion (F8).
pub const DISCOVERY_EVENT_CHANNEL_CAP: usize = 128;
/// Maximum candidate IPs stored per discovered device (F8).
pub const MAX_CANDIDATE_IPS_PER_DEVICE: usize = 4;

/// Event hasil mDNS discovery yang dikirim ke UI thread.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// Perangkat Ferrash lain ditemukan atau diperbarui informasinya.
    DeviceUpserted(Device),
    /// Perangkat Ferrash tidak lagi tersedia di jaringan lokal.
    DeviceRemoved { fullname: String },
    /// Pembaruan status proses scanning mDNS.
    StatusChanged { scanning: bool, message: String },
    /// Terjadi kegagalan saat memulai/menjalankan mDNS daemon.
    Error(String),
}

/// Mengelola siklus hidup `ServiceDaemon` mDNS (register, browse, refresh, dan shutdown).
pub struct DiscoveryService {
    daemon: Option<ServiceDaemon>,
    registered_fullname: Option<String>,
    browse_stop_tx: Option<watch::Sender<bool>>,
}

impl DiscoveryService {
    /// Membuat instance `DiscoveryService` dengan memulai `ServiceDaemon` mDNS.
    pub fn new() -> Result<Self, String> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| format!("Failed to initialize mDNS discovery daemon: {e}"))?;
        Ok(Self {
            daemon: Some(daemon),
            registered_fullname: None,
            browse_stop_tx: None,
        })
    }

    /// Mendaftarkan (atau mendaftarkan ulang) perangkat Ferrash lokal di jaringan mDNS.
    pub fn register_local(&mut self, identity: &LocalIdentity) -> Result<(), String> {
        // Hapus registrasi lama terlebih dahulu bila nama/port berubah.
        self.unregister_local();

        let Some(daemon) = self.daemon.as_ref() else {
            return Err("mDNS daemon is not running.".to_string());
        };

        let short_id: String = identity
            .device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        let instance_name = format!(
            "ferrash-{}",
            if short_id.is_empty() {
                "node"
            } else {
                &short_id
            }
        );
        let host_label = sanitize_mdns_host_label(&identity.device_name, &short_id);
        let host_name = format!("{host_label}.local.");

        let ready_str = if identity.receive_ready { "1" } else { "0" };
        // Keep `ver=1.0` for backward discovery with legacy v1.0-v1.2 peers, while advertising
        // v2 capability via `pv=2.0,1.0` and untrusted readiness UX hint via `ready=1|0`.
        let properties = [
            ("id", identity.device_id.as_str()),
            ("name", identity.device_name.as_str()),
            ("dtype", identity.device_type.as_protocol_str()),
            ("ver", PROTOCOL_VERSION),
            ("pv", "2.0,1.0"),
            ("ready", ready_str),
        ];

        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            identity.listen_port,
            &properties[..],
        )
        .map_err(|e| format!("Failed to construct mDNS service info: {e}"))?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        daemon
            .register(service_info)
            .map_err(|e| format!("Failed to advertise Ferrash via mDNS: {e}"))?;

        self.registered_fullname = Some(fullname);
        Ok(())
    }

    /// Menghapus iklan mDNS perangkat lokal agar peer lain menerima sinyal goodbye.
    pub fn unregister_local(&mut self) {
        if let (Some(daemon), Some(fullname)) =
            (self.daemon.as_ref(), self.registered_fullname.take())
        {
            let _ = daemon.unregister(&fullname);
        }
    }

    /// Memulai background task async untuk mendengarkan perangkat Ferrash lain di LAN (bounded channel — F8).
    pub fn start_browsing(
        &mut self,
        runtime: &Handle,
        local_device_id: String,
        event_tx: mpsc::Sender<DiscoveryEvent>,
        repaint_ctx: Option<egui::Context>,
    ) -> Result<(), String> {
        self.stop_browsing();

        let Some(daemon) = self.daemon.as_ref() else {
            return Err("mDNS daemon is not running.".to_string());
        };

        let receiver = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| format!("Failed to start mDNS browse: {e}"))?;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        self.browse_stop_tx = Some(stop_tx);

        let _ = event_tx.try_send(DiscoveryEvent::StatusChanged {
            scanning: true,
            message: "Scanning local network via mDNS...".to_string(),
        });
        if let Some(ctx) = &repaint_ctx {
            ctx.request_repaint();
        }

        runtime.spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    event = receiver.recv_async() => {
                        let Ok(ev) = event else {
                            break;
                        };
                        match ev {
                            ServiceEvent::ServiceResolved(info) => {
                                if let Some(device) = parse_resolved_service(&info, &local_device_id) {
                                    let _ = event_tx.try_send(DiscoveryEvent::DeviceUpserted(device));
                                    if let Some(ctx) = &repaint_ctx {
                                        ctx.request_repaint();
                                    }
                                }
                            }
                            ServiceEvent::ServiceRemoved(_ty, fullname) => {
                                let _ = event_tx.try_send(DiscoveryEvent::DeviceRemoved { fullname });
                                if let Some(ctx) = &repaint_ctx {
                                    ctx.request_repaint();
                                }
                            }
                            ServiceEvent::SearchStarted(_) => {
                                let _ = event_tx.try_send(DiscoveryEvent::StatusChanged {
                                    scanning: true,
                                    message: "Listening for nearby Ferrash devices".to_string(),
                                });
                                if let Some(ctx) = &repaint_ctx {
                                    ctx.request_repaint();
                                }
                            }
                            ServiceEvent::SearchStopped(_) => {
                                let _ = event_tx.try_send(DiscoveryEvent::StatusChanged {
                                    scanning: false,
                                    message: "Discovery paused".to_string(),
                                });
                                if let Some(ctx) = &repaint_ctx {
                                    ctx.request_repaint();
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(())
    }

    /// Menghentikan task browsing mDNS secara bersih.
    pub fn stop_browsing(&mut self) {
        if let Some(stop_tx) = self.browse_stop_tx.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(daemon) = self.daemon.as_ref() {
            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
        }
    }

    /// Menghentikan seluruh aktivitas mDNS secara bersih (dipanggil saat keluar aplikasi).
    pub fn shutdown(&mut self) {
        self.stop_browsing();
        self.unregister_local();
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.shutdown();
        }
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Memvalidasi dan mengubah hasil `ServiceInfo` mDNS menjadi struct `Device` Ferrash.
/// Mengembalikan `None` jika itu adalah perangkat sendiri atau metadata tidak valid.
fn parse_resolved_service(info: &ServiceInfo, local_device_id: &str) -> Option<Device> {
    let raw_id = info.get_property_val_str("id")?;
    let device_id = validate_device_id(raw_id).ok()?;

    // Jangan tampilkan komputer ini sendiri di daftar Nearby devices.
    if device_id == local_device_id {
        return None;
    }

    let raw_name = info
        .get_property_val_str("name")
        .unwrap_or_else(|| info.get_hostname().trim_end_matches('.'));
    let name = sanitize_device_name(raw_name).ok()?;

    let port = info.get_port();
    if !AppConfig::is_valid_port(port) {
        return None;
    }

    let protocol_version = info
        .get_property_val_str("pv")
        .and_then(|pv| {
            pv.split(',')
                .map(str::trim)
                .find(|v| v.starts_with("2.") || is_compatible_protocol(v))
        })
        .or_else(|| info.get_property_val_str("ver").map(str::trim))
        .unwrap_or(PROTOCOL_VERSION)
        .to_string();
    if !protocol_version.starts_with("2.") && !is_compatible_protocol(&protocol_version) {
        return None;
    }

    let device_type = info
        .get_property_val_str("dtype")
        .map(DeviceType::from_protocol_str)
        .unwrap_or(DeviceType::Other);

    let local_v6_prefixes = local_ipv6_slash64_prefixes();
    let allowed_addrs: Vec<IpAddr> = info
        .get_addresses()
        .iter()
        .copied()
        .filter(|a| is_allowed_discovery_ip(*a, &local_v6_prefixes))
        .collect();

    let Some(preferred_ip) = select_preferred_ip_from_slice(&allowed_addrs) else {
        log_security_or_net(
            "Discovery",
            "DISCOVERY_FAILURE",
            &[
                ("device_id", &device_id),
                ("reason", "no_allowed_lan_ip_address"),
            ],
        );
        return None;
    };

    let all_addrs: Vec<String> = allowed_addrs.iter().map(|a| a.to_string()).collect();
    let ordered_candidates: Vec<String> =
        crate::network::diagnostics::parse_and_order_candidates(&all_addrs, port)
            .map(|list| {
                list.into_iter()
                    .map(|c| c.raw)
                    .take(MAX_CANDIDATE_IPS_PER_DEVICE)
                    .collect()
            })
            .unwrap_or_else(|_| vec![preferred_ip.to_string()]);
    let receive_ready = info
        .get_property_val_str("ready")
        .map(|v| v.trim() != "0")
        .unwrap_or(true);

    log_security_or_net(
        "Discovery",
        "device_discovered",
        &[
            ("device_id", &device_id),
            ("name", &name),
            ("selected_ip", &preferred_ip.to_string()),
            ("port", &port.to_string()),
            ("ready", if receive_ready { "1" } else { "0" }),
            ("all_addrs", &all_addrs.join(",")),
        ],
    );

    Some(Device {
        id: device_id,
        name,
        device_type,
        ip_address: preferred_ip.to_string(),
        candidate_ips: ordered_candidates,
        port,
        protocol_version,
        status: ConnectionStatus::Discovered,
        is_manual: false,
        mdns_fullname: Some(info.get_fullname().to_string()),
        last_error: None,
        cert_fingerprint: None,
        receive_ready,
    })
}

/// Returns local host IPv6 `/64` prefixes so on-link residential IPv6 peers are permitted
/// while external public IPv6 targets (SSRF/port-scan oracle) are rejected from mDNS discovery (F8).
pub fn local_ipv6_slash64_prefixes() -> Vec<[u16; 4]> {
    let Ok(ifaces) = local_ip_address::list_afinet_netifas() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_name, ip) in ifaces {
        if let IpAddr::V6(v6) = ip {
            if !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80 {
                let s = v6.segments();
                let prefix = [s[0], s[1], s[2], s[3]];
                if !out.contains(&prefix) {
                    out.push(prefix);
                }
            }
        }
    }
    out
}

/// Validates whether an mDNS-advertised IP is permitted for automatic discovery (F8).
/// Strictly rejects loopback, unspecified, multicast, broadcast, bare link-local IPv6,
/// public IPv4, and off-link public IPv6 to prevent SSRF / LAN-oracle poisoning.
/// (Explicit user-entered manual IPs bypass this filter.)
pub fn is_allowed_discovery_ip(addr: IpAddr, local_v6_prefixes: &[[u16; 4]]) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
            {
                return false;
            }
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_allowed_discovery_ip(IpAddr::V4(mapped_v4), local_v6_prefixes);
            }
            let segs = v6.segments();
            // Reject bare link-local fe80::/10 and documentation 2001:db8::/32.
            if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] == 0x2001 && segs[1] == 0x0db8) {
                return false;
            }
            // Allow ULA fc00::/7 (private LAN / Tailscale)
            if (segs[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // Allow global IPv6 ONLY if on the same local /64 LAN prefix.
            let prefix = [segs[0], segs[1], segs[2], segs[3]];
            local_v6_prefixes.contains(&prefix)
        }
    }
}

/// Priority:
/// 1. Private/LAN IPv4 (excluding loopback, link-local 169.254/16, and CGNAT/Tailscale 100.64/10)
/// 2. Global/LAN IPv6 (excluding loopback, link-local fe80::/10, and Tailscale ULA fd7a:115c:a1e0::/48)
/// 3. CGNAT/Tailscale IPv4 or Tailscale IPv6
/// 4. IPv4 link-local (169.254/16)
///
/// Bare un-scoped IPv6 link-local (fe80::/10) is intentionally excluded because Windows
/// cannot connect to an un-scoped link-local IPv6 address without an interface scope ID.
pub fn select_preferred_ip_from_slice(addrs: &[IpAddr]) -> Option<IpAddr> {
    let mut v4_lan: Option<IpAddr> = None;
    let mut v4_cgnat: Option<IpAddr> = None;
    let mut v4_link_local: Option<IpAddr> = None;
    let mut v6_lan: Option<IpAddr> = None;
    let mut v6_vpn: Option<IpAddr> = None;

    for addr in addrs {
        match addr {
            IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_unspecified() {
                    continue;
                }
                let octets = v4.octets();
                let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
                if v4.is_link_local() {
                    v4_link_local.get_or_insert(IpAddr::V4(*v4));
                } else if is_cgnat {
                    v4_cgnat.get_or_insert(IpAddr::V4(*v4));
                } else {
                    v4_lan.get_or_insert(IpAddr::V4(*v4));
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    continue;
                }
                let segs = v6.segments();
                let is_ll = (segs[0] & 0xffc0) == 0xfe80;
                if is_ll {
                    // Bare fe80:: without scope_id is unconnectable on Windows.
                    continue;
                }
                let is_tailscale_ula = segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0;
                if is_tailscale_ula {
                    v6_vpn.get_or_insert(IpAddr::V6(*v6));
                } else {
                    v6_lan.get_or_insert(IpAddr::V6(*v6));
                }
            }
        }
    }

    v4_lan
        .or(v6_lan)
        .or(v4_cgnat)
        .or(v6_vpn)
        .or(v4_link_local)
}

/// Membuat hostname mDNS yang valid sesuai aturan RFC (`a-z`, `0-9`, `-`, maksimal 48 karakter).
fn sanitize_mdns_host_label(name: &str, short_id: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    let prefix: String = trimmed.chars().take(32).collect();

    if prefix.is_empty() {
        format!("ferrash-{short_id}")
    } else if short_id.is_empty() {
        prefix
    } else {
        format!("{prefix}-{short_id}")
    }
}

#[cfg(test)]
mod tests {
    use super::select_preferred_ip_from_slice;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn select_preferred_ip_skips_unscoped_link_local_v6_and_prefers_lan_v4_over_tailscale() {
        let ll_v6: IpAddr = "fe80::203f:cfff:fec1:e4b".parse().unwrap();
        assert_eq!(select_preferred_ip_from_slice(&[ll_v6]), None);

        let ts_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 96, 157, 85));
        let lan_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 84));
        let global_v6: IpAddr = IpAddr::V6("2404:c0:a607:bf26::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            select_preferred_ip_from_slice(&[ll_v6, ts_v4, global_v6, lan_v4]),
            Some(lan_v4)
        );
        assert_eq!(
            select_preferred_ip_from_slice(&[ll_v6, ts_v4, global_v6]),
            Some(global_v6)
        );
    }
}
