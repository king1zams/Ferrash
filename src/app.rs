//! State utama aplikasi Ferrash Windows (`FileTransferApp`).
//!
//! Fitur:
//! - Persistensi pengaturan, bahasa (ID/EN), dan Perangkat tepercaya (`%APPDATA%\Ferrash\config.json`).
//! - Identitas TLS 1.3 persisten + optional mutual TLS untuk autentikasi pengirim Auto Accept.
//! - Responsive layout penuh di semua ukuran jendela tanpa teks atau tombol bertumpuk.

use crate::config::{
    AppConfig, FileConflictBehavior, TrustCheckResult, TrustedDevice, DEFAULT_PORT,
};
use crate::i18n::{
    fmt_auto_accepted, fmt_connected_to, fmt_copied, fmt_device_renamed, fmt_device_trusted,
    fmt_device_untrusted, fmt_files_added, fmt_folder_changed, fmt_incoming_banner,
    fmt_transfer_done, friendly_discovery_status, friendly_progress_detail, friendly_ui_error,
    theme_label, tr,
};
use crate::models::device::{
    build_local_device, detect_local_ipv4, ConnectionStatus, Device, DeviceType,
};
use crate::models::transfer::{
    ActiveTransfer, HistoryFilter, IncomingTransferRequest, SelectedFile, TransferRecord,
    TransferStatus,
};
use crate::network::connection::{ConnectionEvent, LocalIdentity};
use crate::network::diagnostics::ConnectionDiagnostic;
use crate::network::discovery::DiscoveryEvent;
use crate::network::pairing::{encode_qr, PairingPayload, QrMatrix};
use crate::network::transfer::{IncomingApproval, IncomingOfferHandle, TransferEvent};
use crate::network::{NetworkEvent, NetworkManager};
use crate::storage::file_manager::ConflictResolution;
use crate::ui::components::{compact_button, icon_button, icon_widget, paint_ambient_backdrop, UiIcon};
use crate::ui::diagnostics_ui::{render_connection_diagnostics_dialog, DiagnosticsDialogAction};
use crate::ui::dialogs::{
    render_confirm_dialog, render_incoming_transfer_dialog, render_manual_connect_dialog,
    render_my_qr_dialog, render_pair_by_code_dialog, render_pairing_confirm_dialog,
    render_rename_device_dialog, ConfirmDialogAction, IncomingDialogAction, ManualConnectAction,
    MyQrDialogAction, PairByCodeAction, PairingConfirmAction, RenameDeviceAction,
};
use crate::ui::history::{render_history, HistoryAction};
use crate::ui::overview::{render_overview, OverviewAction, OverviewData};
use crate::ui::receive::{render_receive, ReceiveAction, ReceiveViewData};
use crate::ui::send::{render_send, SendAction, SendViewData};
use crate::ui::settings::{render_settings, SettingsAction};
use crate::ui::sidebar::{render_sidebar, NavPage, SidebarData};
use crate::ui::theme::{
    apply_theme, configure_system_fonts, resolve_is_dark, with_alpha, ThemeTokens,
    BUTTON_HEIGHT_SM, CONTENT_PADDING, FONT_SECONDARY, ICON_SM, RADIUS_SM, SPACE_MD, SPACE_SM,
};
use egui::{Align, Context, CornerRadius, Frame, Key, Label, Layout, Margin, RichText, Stroke, Vec2};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Struct utama yang menyimpan seluruh state aplikasi Ferrash saat berjalan.
pub struct FileTransferApp {
    config: AppConfig,
    last_applied_dark: bool,
    active_page: NavPage,
    page_changed_at: Instant,

    // Jaringan, TLS 1.3, mDNS, dan transfer engine
    network: NetworkManager,
    local_ip: Option<String>,
    local_short_code: String,
    listener_active: bool,
    is_scanning: bool,
    scan_spinner_until: Option<Instant>,
    discovery_raw_status: String,
    network_error_raw: Option<String>,

    // Perangkat nyata, send queue, transfer aktif, antrean masuk nyata, & riwayat
    nearby_devices: Vec<Device>,
    selected_device_id: Option<String>,
    selected_files: Vec<SelectedFile>,
    active_transfers: Vec<ActiveTransfer>,
    pending_offers: Vec<IncomingOfferHandle>,
    transfer_history: Vec<TransferRecord>,
    history_filter: HistoryFilter,
    history_search: String,

    // Input sementara pada Settings
    port_input: String,
    port_error: Option<String>,

    // State dialog modal
    active_incoming_modal_id: Option<String>,
    show_manual_connect: bool,
    manual_ip_input: String,
    manual_port_input: String,
    manual_connecting: bool,
    manual_connect_error: Option<String>,
    show_rename_dialog: bool,
    rename_draft: String,
    rename_error: Option<String>,
    show_clear_history_confirm: bool,
    pending_pairing_device_id: Option<String>,
    show_my_qr_dialog: bool,
    cached_qr_uri: String,
    cached_qr_matrix: Option<QrMatrix>,
    show_pair_by_code_dialog: bool,
    pair_code_input: String,
    pair_code_error: Option<String>,
    pending_qr_trust: Option<PairingPayload>,

    // Smart Connection Diagnostics state
    last_diagnostic: Option<ConnectionDiagnostic>,
    show_diagnostics_modal: bool,
    diagnostics_running: bool,
    diagnostics_show_technical: bool,
    diagnostics_target_id: Option<String>,

    // Notifikasi inline ringkas (pesan, apakah_error)
    status_banner: Option<(String, bool)>,
}

impl FileTransferApp {
    /// Membuat instance aplikasi baru, memuat konfigurasi persisten, font, tema, dan jaringan.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_system_fonts(&cc.egui_ctx);

        let loaded_cfg = AppConfig::load_or_default_checked();
        let config = loaded_cfg.config;
        let initial_banner = loaded_cfg.storage_warning.map(|w| (w, true));
        let tokens = apply_theme(&cc.egui_ctx, config.theme);
        let local_ip = detect_local_ipv4();
        let port_input = config.port.to_string();

        let local_identity = LocalIdentity {
            device_id: config.device_id.clone(),
            device_name: config.device_name.clone(),
            device_type: DeviceType::Windows,
            listen_port: config.port,
            cert_fingerprint: String::new(),
            receive_folder: config.receive_folder.clone(),
            receive_ready: config.receive_ready,
        };

        let initial_policy = crate::network::v2_engine::ReceivePolicy::from_config(&config);
        let (network, local_short_code) = NetworkManager::start_with_policy(
            local_identity,
            initial_policy,
            config.discovery_enabled,
            Some(cc.egui_ctx.clone()),
        );

        let recovered_transfers: Vec<ActiveTransfer> = network
            .load_recovered_outbound_resumes()
            .into_iter()
            .map(|rec| {
                let summary = rec.summary_name();
                let total_files = rec.files.len().max(1);
                let current_idx = rec
                    .next_uncompleted_file_index()
                    .map(|i| (i as usize) + 1)
                    .unwrap_or(total_files);
                ActiveTransfer {
                    transfer_id: rec.transfer_id,
                    direction: crate::models::transfer::TransferDirection::Sent,
                    file_name: summary,
                    total_files,
                    current_file_index: current_idx,
                    peer_name: rec.target_name,
                    total_bytes: rec.total_bytes,
                    transferred_bytes: rec.transferred_bytes,
                    speed_mb_s: 0.0,
                    eta_seconds: None,
                    status: TransferStatus::Interrupted,
                    detail_message: Some(friendly_progress_detail(
                        config.language,
                        TransferStatus::Interrupted,
                        crate::models::transfer::TransferDirection::Sent,
                        "",
                        current_idx,
                        total_files,
                    )),
                    can_resume: true,
                }
            })
            .collect();

        let initial_discovery_raw = if config.discovery_enabled {
            "scanning".to_string()
        } else {
            "disabled".to_string()
        };

        Self {
            config,
            last_applied_dark: tokens.is_dark,
            active_page: NavPage::Overview,
            page_changed_at: Instant::now(),
            network,
            local_ip,
            local_short_code,
            listener_active: false,
            is_scanning: true,
            scan_spinner_until: Some(Instant::now() + Duration::from_secs(4)),
            discovery_raw_status: initial_discovery_raw,
            network_error_raw: None,
            nearby_devices: Vec::new(),
            selected_device_id: None,
            selected_files: Vec::new(),
            active_transfers: recovered_transfers,
            pending_offers: Vec::new(),
            transfer_history: Vec::new(),
            history_filter: HistoryFilter::All,
            history_search: String::new(),
            port_input,
            port_error: None,
            active_incoming_modal_id: None,
            show_manual_connect: false,
            manual_ip_input: String::new(),
            manual_port_input: DEFAULT_PORT.to_string(),
            manual_connecting: false,
            manual_connect_error: None,
            show_rename_dialog: false,
            rename_draft: String::new(),
            rename_error: None,
            show_clear_history_confirm: false,
            pending_pairing_device_id: None,
            show_my_qr_dialog: false,
            cached_qr_uri: String::new(),
            cached_qr_matrix: None,
            show_pair_by_code_dialog: false,
            pair_code_input: String::new(),
            pair_code_error: None,
            pending_qr_trust: None,
            last_diagnostic: None,
            show_diagnostics_modal: false,
            diagnostics_running: false,
            diagnostics_show_technical: false,
            diagnostics_target_id: None,
            status_banner: initial_banner,
        }
    }

    fn persist_config(&self) {
        if let Err(err) = self.config.save() {
            eprintln!("[Ferrash][Config] {err}");
        }
    }

    /// Menyelaraskan perubahan pengaturan lokal & `ReceivePolicy` ke `NetworkManager` dan menyimpannya ke disk.
    fn sync_network_settings(&mut self) {
        self.network.sync_local_settings(
            self.config.device_name.clone(),
            self.config.port,
            self.config.receive_folder.clone(),
            self.config.receive_ready,
        );
        self.network.sync_receive_policy(&self.config);
        self.persist_config();
    }

    /// Memetakan preferensi konflik file ke `ConflictResolution` yang aman untuk Auto Accept.
    fn auto_accept_conflict_resolution(&self) -> ConflictResolution {
        match self.config.conflict_behavior {
            FileConflictBehavior::Ask | FileConflictBehavior::Rename => ConflictResolution::Rename,
            FileConflictBehavior::Replace => ConflictResolution::Replace,
            FileConflictBehavior::Skip => ConflictResolution::Cancel,
        }
    }

    /// Membuka dialog verifikasi fingerprint eksplisit sebelum mempercayai perangkat.
    fn trust_nearby_device(&mut self, device_id: &str) {
        let Some(dev) = self.nearby_devices.iter().find(|d| d.id == device_id) else {
            return;
        };
        if dev
            .cert_fingerprint
            .as_deref()
            .is_some_and(|f| f.len() == 64)
        {
            self.pending_pairing_device_id = Some(dev.id.clone());
        }
    }

    /// Menyimpan perangkat ke daftar Perangkat tepercaya setelah pengguna memverifikasi fingerprint secara eksplisit.
    fn confirm_trust_device(&mut self, device_id: &str) {
        let lang = self.config.language;
        let Some(dev) = self.nearby_devices.iter().find(|d| d.id == device_id) else {
            return;
        };
        let Some(fp) = dev.cert_fingerprint.clone().filter(|f| f.len() == 64) else {
            return;
        };
        let name = dev.name.clone();
        let entry = TrustedDevice {
            device_id: dev.id.clone(),
            device_name: name.clone(),
            device_type: dev.device_type,
            cert_fingerprint: fp,
        };
        if self.config.trust_device(entry) {
            self.network.sync_receive_policy(&self.config);
            self.persist_config();
            self.status_banner = Some((fmt_device_trusted(lang, &name), false));
        }
    }

    /// Membuka dialog QR Pairing milik perangkat ini dengan cache matrix QR.
    fn open_my_qr_dialog(&mut self) {
        let Some(fp) = self.network.local_cert_fingerprint() else {
            self.status_banner = Some((
                if self.config.language == crate::config::AppLanguage::Indonesian {
                    "Identitas keamanan lokal tidak tersedia.".to_string()
                } else {
                    "Local security identity is unavailable.".to_string()
                },
                true,
            ));
            return;
        };
        let payload = PairingPayload {
            device_id: self.config.device_id.clone(),
            device_name: self.config.device_name.clone(),
            device_type: DeviceType::Windows,
            cert_fingerprint: fp,
            ip: self.local_ip.clone(),
            port: self.config.port,
        };
        let uri = payload.to_uri();
        if self.cached_qr_uri != uri || self.cached_qr_matrix.is_none() {
            self.cached_qr_matrix = encode_qr(&uri).ok();
            self.cached_qr_uri = uri;
        }
        self.show_my_qr_dialog = true;
    }

    /// Memulai verifikasi TLS 1.3 terpin dari payload QR pairing; trust hanya disimpan jika handshake valid.
    fn start_qr_pinned_pairing(&mut self, payload: PairingPayload) {
        let is_id = self.config.language == crate::config::AppLanguage::Indonesian;
        let Some(ip_str) = payload.ip.as_deref() else {
            self.pair_code_error = Some(if is_id {
                "Kode pairing tidak menyertakan alamat IP perangkat.".to_string()
            } else {
                "Pairing code does not include a reachable IP address.".to_string()
            });
            return;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            self.pair_code_error = Some(if is_id {
                "Alamat IP pada kode pairing tidak valid.".to_string()
            } else {
                "IP address in pairing code is invalid.".to_string()
            });
            return;
        };
        if payload.device_id == self.config.device_id {
            self.pair_code_error = Some(if is_id {
                "Tidak dapat memasangkan perangkat dengan dirinya sendiri.".to_string()
            } else {
                "Cannot pair this device with itself.".to_string()
            });
            return;
        }

        let target_key = payload.device_id.clone();
        let expected_fp = payload.cert_fingerprint.clone();
        let port = payload.port;
        self.pending_qr_trust = Some(payload);
        self.pair_code_error = None;
        self.show_pair_by_code_dialog = false;
        self.network
            .connect_to_device(target_key, ip, port, true, Some(expected_fp));
    }

    /// Memproses seluruh event dari `NetworkManager` tanpa memblokir GUI thread.
    fn process_network_events(&mut self) {
        let events = self.network.poll_events();
        for event in events {
            match event {
                NetworkEvent::Discovery(disc_ev) => self.handle_discovery_event(disc_ev),
                NetworkEvent::Connection(conn_ev) => self.handle_connection_event(conn_ev),
                NetworkEvent::Transfer(tx_ev) => self.handle_transfer_event(tx_ev),
            }
        }
    }

    fn show_scan_spinner(&self) -> bool {
        self.is_scanning
            && self
                .scan_spinner_until
                .is_some_and(|until| Instant::now() < until)
    }

    fn handle_discovery_event(&mut self, event: DiscoveryEvent) {
        match event {
            DiscoveryEvent::DeviceUpserted(discovered) => {
                self.upsert_device(discovered, false);
            }
            DiscoveryEvent::DeviceRemoved { fullname } => {
                if let Some(pos) = self
                    .nearby_devices
                    .iter()
                    .position(|d| d.mdns_fullname.as_deref() == Some(fullname.as_str()))
                {
                    let removed_id = self.nearby_devices[pos].id.clone();
                    if self.nearby_devices[pos].is_manual {
                        self.nearby_devices[pos].status = ConnectionStatus::Disconnected;
                        self.nearby_devices[pos].mdns_fullname = None;
                    } else {
                        self.nearby_devices.remove(pos);
                        if self.selected_device_id.as_deref() == Some(removed_id.as_str()) {
                            self.selected_device_id =
                                self.nearby_devices.first().map(|d| d.id.clone());
                        }
                    }
                }
            }
            DiscoveryEvent::StatusChanged { scanning, message } => {
                self.is_scanning = scanning;
                self.scan_spinner_until = if scanning {
                    Some(Instant::now() + Duration::from_secs(4))
                } else {
                    None
                };
                self.discovery_raw_status = message;
            }
            DiscoveryEvent::Error(err) => {
                eprintln!("[Ferrash][Discovery] {err}");
                self.is_scanning = false;
                self.scan_spinner_until = None;
                self.network_error_raw = Some(err);
            }
        }
    }

    fn handle_connection_event(&mut self, event: ConnectionEvent) {
        let lang = self.config.language;
        match event {
            ConnectionEvent::ListenerStarted { port: _ } => {
                self.listener_active = true;
                self.network_error_raw = None;
                self.local_ip = detect_local_ipv4();
                if self.config.discovery_enabled {
                    self.discovery_raw_status = "scanning".to_string();
                }
            }
            ConnectionEvent::ListenerFailed { port: _, error } => {
                eprintln!("[Ferrash][Listener] {error}");
                self.listener_active = false;
                self.network_error_raw = Some(error);
            }
            ConnectionEvent::IncomingPeerVerified { device } => {
                if let TrustCheckResult::FingerprintMismatch { .. } = self
                    .config
                    .verify_trusted_identity(&device.id, device.cert_fingerprint.as_deref())
                {
                    let msg = if lang == crate::config::AppLanguage::Indonesian {
                        format!(
                            "Identitas keamanan '{}' tidak cocok dengan perangkat tepercaya yang tersimpan.",
                            device.name
                        )
                    } else {
                        format!(
                            "Security identity mismatch for trusted device '{}'. Connection rejected.",
                            device.name
                        )
                    };
                    self.status_banner = Some((msg, true));
                    return;
                }
                let peer_name = device.name.clone();
                self.upsert_device(device, true);
                self.status_banner = Some((fmt_connected_to(lang, &peer_name), false));
            }
            ConnectionEvent::HandshakeCompleted {
                target_key,
                target_ip: _,
                target_port: _,
                is_manual,
                result,
                diagnostic,
            } => {
                if is_manual {
                    self.manual_connecting = false;
                }
                if let Some(diag) = diagnostic.as_deref() {
                    self.last_diagnostic = Some(diag.clone());
                }

                match result {
                    Ok(verified_device) => {
                        // Tolak tegas jika device_id sudah dipercaya tetapi sertifikat TLS berubah.
                        if let TrustCheckResult::FingerprintMismatch { .. } = self
                            .config
                            .verify_trusted_identity(
                                &verified_device.id,
                                verified_device.cert_fingerprint.as_deref(),
                            )
                        {
                            self.pending_qr_trust = None;
                            let mismatch_msg = if lang == crate::config::AppLanguage::Indonesian {
                                format!(
                                    "Koneksi ke '{}' ditolak: fingerprint sertifikat tidak cocok dengan perangkat tepercaya.",
                                    verified_device.name
                                )
                            } else {
                                format!(
                                    "Connection to '{}' rejected: certificate fingerprint does not match trusted device.",
                                    verified_device.name
                                )
                            };
                            if let Some(dev) =
                                self.nearby_devices.iter_mut().find(|d| d.id == target_key)
                            {
                                dev.status = ConnectionStatus::Disconnected;
                                dev.last_error = Some(mismatch_msg.clone());
                            }
                            if is_manual {
                                self.manual_connect_error = Some(mismatch_msg.clone());
                            }
                            self.status_banner = Some((mismatch_msg, true));
                            return;
                        }

                        let name = verified_device.name.clone();
                        let id = verified_device.id.clone();
                        let verified_fp = verified_device.cert_fingerprint.clone();
                        let verified_type = verified_device.device_type;

                        self.upsert_device(verified_device, true);
                        self.selected_device_id = Some(id.clone());

                        if is_manual {
                            self.show_manual_connect = false;
                            self.manual_connect_error = None;
                            self.manual_ip_input.clear();
                        }

                        // Jika handshake berasal dari pairing QR terpin & fingerprint cocok -> simpan trust.
                        if let Some(qr_payload) = self.pending_qr_trust.take() {
                            if qr_payload.device_id == id
                                && verified_fp.as_deref().is_some_and(|fp| {
                                    fp.eq_ignore_ascii_case(&qr_payload.cert_fingerprint)
                                })
                            {
                                let entry = TrustedDevice {
                                    device_id: id,
                                    device_name: name.clone(),
                                    device_type: verified_type,
                                    cert_fingerprint: qr_payload.cert_fingerprint,
                                };
                                if self.config.trust_device(entry) {
                                    self.persist_config();
                                    self.status_banner =
                                        Some((fmt_device_trusted(lang, &name), false));
                                    return;
                                }
                            }
                        }

                        self.status_banner = Some((fmt_connected_to(lang, &name), false));
                    }
                    Err(err_msg) => {
                        self.pending_qr_trust = None;
                        eprintln!("[Ferrash][Connect] {err_msg}");
                        let friendly = diagnostic
                            .as_deref()
                            .map(|d| d.relocalized(lang).title)
                            .unwrap_or_else(|| friendly_ui_error(lang, &err_msg));
                        if let Some(dev) =
                            self.nearby_devices.iter_mut().find(|d| d.id == target_key)
                        {
                            dev.status = ConnectionStatus::Disconnected;
                            dev.last_error = Some(friendly.clone());
                        }

                        if is_manual {
                            self.manual_connect_error = Some(friendly);
                        } else {
                            self.status_banner = Some((friendly, true));
                        }
                    }
                }
            }
            ConnectionEvent::DiagnosticsCompleted {
                target_key,
                diagnostic,
            } => {
                self.diagnostics_running = false;
                let localized = diagnostic.relocalized(lang);
                if !localized.is_success() {
                    if let Some(key) = target_key.as_deref() {
                        if let Some(dev) = self.nearby_devices.iter_mut().find(|d| d.id == key) {
                            dev.last_error = Some(localized.title.clone());
                        }
                    }
                    if !self.show_diagnostics_modal {
                        self.status_banner = Some((localized.title.clone(), true));
                    }
                }
                self.last_diagnostic = Some(localized);
            }
        }
    }

    fn handle_transfer_event(&mut self, event: TransferEvent) {
        let lang = self.config.language;
        let s = tr(lang);

        match event {
            TransferEvent::IncomingOffer(handle) => {
                let trust_state = self.config.verify_trusted_identity(
                    &handle.request.sender_id,
                    handle.request.authenticated_fingerprint.as_deref(),
                );

                // Jika pengirim mengklaim device_id milik perangkat tepercaya tetapi sertifikat TLS-nya berbeda -> TOLAK.
                if let TrustCheckResult::FingerprintMismatch { .. } = trust_state {
                    let sender = handle.request.sender_name.clone();
                    let _ = handle.decision_tx.send(IncomingApproval {
                        accepted: false,
                        conflict_resolution: ConflictResolution::Cancel,
                        save_dir: self.config.receive_folder.clone(),
                        reason: Some(
                            "Trusted device certificate fingerprint mismatch.".to_string(),
                        ),
                    });
                    let warn_msg = if lang == crate::config::AppLanguage::Indonesian {
                        format!(
                            "Permintaan dari '{}' ditolak karena identitas sertifikat tidak cocok.",
                            sender
                        )
                    } else {
                        format!(
                            "Transfer from '{}' rejected: certificate fingerprint mismatch.",
                            sender
                        )
                    };
                    self.status_banner = Some((warn_msg, true));
                    return;
                }

                let is_trusted_sender =
                    self.config.auto_accept_enabled && trust_state == TrustCheckResult::Trusted;

                if is_trusted_sender {
                    let sender = handle.request.sender_name.clone();
                    let summary = handle.request.summary_name();
                    let resolution = self.auto_accept_conflict_resolution();
                    let approval = IncomingApproval {
                        accepted: true,
                        conflict_resolution: resolution,
                        save_dir: self.config.receive_folder.clone(),
                        reason: None,
                    };
                    let _ = handle.decision_tx.send(approval);
                    self.status_banner =
                        Some((fmt_auto_accepted(lang, &sender, &summary), false));
                    return;
                }

                let req_id = handle.request.id.clone();
                let sender = handle.request.sender_name.clone();
                let count = handle.request.file_count();
                self.pending_offers.push(handle);
                if self.active_incoming_modal_id.is_none() {
                    self.active_incoming_modal_id = Some(req_id);
                }
                self.status_banner = Some((fmt_incoming_banner(lang, &sender, count), false));
            }
            TransferEvent::Progress(upd) => {
                let friendly_detail = friendly_progress_detail(
                    lang,
                    upd.status,
                    upd.direction,
                    &upd.peer_name,
                    upd.current_file_index,
                    upd.total_files,
                );
                if let Some(existing) = self
                    .active_transfers
                    .iter_mut()
                    .find(|t| t.transfer_id == upd.transfer_id)
                {
                    existing.file_name = upd.current_file_name;
                    existing.current_file_index = upd.current_file_index;
                    existing.total_files = upd.total_files;
                    existing.transferred_bytes = upd.transferred_bytes;
                    existing.total_bytes = upd.total_bytes;
                    existing.speed_mb_s = upd.speed_mb_s;
                    existing.eta_seconds = upd.eta_seconds;
                    existing.status = upd.status;
                    existing.detail_message = Some(friendly_detail);
                } else {
                    self.active_transfers.insert(
                        0,
                        ActiveTransfer {
                            transfer_id: upd.transfer_id,
                            direction: upd.direction,
                            file_name: upd.current_file_name,
                            total_files: upd.total_files,
                            current_file_index: upd.current_file_index,
                            peer_name: upd.peer_name,
                            total_bytes: upd.total_bytes,
                            transferred_bytes: upd.transferred_bytes,
                            speed_mb_s: upd.speed_mb_s,
                            eta_seconds: upd.eta_seconds,
                            status: upd.status,
                            detail_message: Some(friendly_detail),
                            can_resume: false,
                        },
                    );
                }
            }
            TransferEvent::Interrupted {
                transfer_id,
                direction,
                peer_name,
                summary_name,
                transferred_bytes,
                total_bytes,
                can_resume,
                error,
            } => {
                eprintln!("[Ferrash][TransferInterrupted] {transfer_id}: {error}");
                let detail = friendly_progress_detail(
                    lang,
                    TransferStatus::Interrupted,
                    direction,
                    &peer_name,
                    1,
                    1,
                );
                if let Some(tr_item) = self
                    .active_transfers
                    .iter_mut()
                    .find(|t| t.transfer_id == transfer_id)
                {
                    tr_item.transferred_bytes = transferred_bytes.max(tr_item.transferred_bytes);
                    tr_item.total_bytes = total_bytes;
                    tr_item.speed_mb_s = 0.0;
                    tr_item.eta_seconds = None;
                    tr_item.status = TransferStatus::Interrupted;
                    tr_item.detail_message = Some(detail.clone());
                    tr_item.can_resume = can_resume;
                } else {
                    self.active_transfers.insert(
                        0,
                        ActiveTransfer {
                            transfer_id,
                            direction,
                            file_name: summary_name,
                            total_files: 1,
                            current_file_index: 1,
                            peer_name,
                            total_bytes,
                            transferred_bytes,
                            speed_mb_s: 0.0,
                            eta_seconds: None,
                            status: TransferStatus::Interrupted,
                            detail_message: Some(detail.clone()),
                            can_resume,
                        },
                    );
                }
                let banner_msg = if lang == crate::config::AppLanguage::Indonesian {
                    "Transfer terputus. Anda dapat melanjutkannya dari bagian terakhir."
                } else {
                    "Transfer interrupted. You can resume from the last verified offset."
                };
                self.status_banner = Some((banner_msg.to_string(), true));
            }
            TransferEvent::Completed {
                transfer_id,
                direction,
                peer_name,
                summary_name,
                total_bytes,
                saved_paths: _,
            } => {
                let done_detail = friendly_progress_detail(
                    lang,
                    TransferStatus::Completed,
                    direction,
                    &peer_name,
                    1,
                    1,
                );
                if let Some(tr_item) = self
                    .active_transfers
                    .iter_mut()
                    .find(|t| t.transfer_id == transfer_id)
                {
                    tr_item.transferred_bytes = total_bytes;
                    tr_item.total_bytes = total_bytes;
                    tr_item.eta_seconds = Some(0);
                    tr_item.status = TransferStatus::Completed;
                    tr_item.detail_message = Some(done_detail);
                }

                self.transfer_history.insert(
                    0,
                    TransferRecord {
                        id: transfer_id,
                        file_name: summary_name.clone(),
                        peer_name,
                        direction,
                        timestamp: s.time_just_now.to_string(),
                        size_bytes: total_bytes,
                        status: TransferStatus::Completed,
                    },
                );

                self.status_banner =
                    Some((fmt_transfer_done(lang, direction, &summary_name), false));
            }
            TransferEvent::Cancelled {
                transfer_id,
                direction,
                peer_name,
                summary_name,
                total_bytes,
                reason,
            } => {
                eprintln!("[Ferrash][Cancel] {reason}");
                let friendly = friendly_ui_error(lang, &reason);
                self.pending_offers.retain(|h| h.request.id != transfer_id);
                if self.active_incoming_modal_id.as_deref() == Some(transfer_id.as_str()) {
                    self.active_incoming_modal_id = None;
                }

                if let Some(tr_item) = self
                    .active_transfers
                    .iter_mut()
                    .find(|t| t.transfer_id == transfer_id)
                {
                    tr_item.status = TransferStatus::Cancelled;
                    tr_item.eta_seconds = None;
                    tr_item.detail_message = Some(friendly.clone());
                }

                self.transfer_history.insert(
                    0,
                    TransferRecord {
                        id: transfer_id,
                        file_name: summary_name,
                        peer_name,
                        direction,
                        timestamp: s.time_just_now.to_string(),
                        size_bytes: total_bytes,
                        status: TransferStatus::Cancelled,
                    },
                );
                self.status_banner = Some((friendly, true));
            }
            TransferEvent::Failed {
                transfer_id,
                direction,
                peer_name,
                summary_name,
                total_bytes,
                error,
            } => {
                eprintln!("[Ferrash][TransferError] {error}");
                let friendly = friendly_ui_error(lang, &error);
                self.pending_offers.retain(|h| h.request.id != transfer_id);
                if self.active_incoming_modal_id.as_deref() == Some(transfer_id.as_str()) {
                    self.active_incoming_modal_id = None;
                }

                if let Some(tr_item) = self
                    .active_transfers
                    .iter_mut()
                    .find(|t| t.transfer_id == transfer_id)
                {
                    tr_item.status = TransferStatus::Failed;
                    tr_item.eta_seconds = None;
                    tr_item.detail_message = Some(friendly.clone());
                } else {
                    self.active_transfers.insert(
                        0,
                        ActiveTransfer {
                            transfer_id: transfer_id.clone(),
                            direction,
                            file_name: summary_name.clone(),
                            total_files: 1,
                            current_file_index: 1,
                            peer_name: peer_name.clone(),
                            total_bytes,
                            transferred_bytes: 0,
                            speed_mb_s: 0.0,
                            eta_seconds: None,
                            status: TransferStatus::Failed,
                            detail_message: Some(friendly.clone()),
                            can_resume: false,
                        },
                    );
                }

                self.transfer_history.insert(
                    0,
                    TransferRecord {
                        id: transfer_id,
                        file_name: summary_name,
                        peer_name,
                        direction,
                        timestamp: s.time_just_now.to_string(),
                        size_bytes: total_bytes,
                        status: TransferStatus::Failed,
                    },
                );
                self.status_banner = Some((friendly, true));
            }
        }
    }

    fn upsert_device(&mut self, incoming: Device, promote_to_connected: bool) {
        let existing_idx = self.nearby_devices.iter().position(|d| {
            d.id == incoming.id || (d.ip_address == incoming.ip_address && d.port == incoming.port)
        });

        if let Some(idx) = existing_idx {
            let entry = &mut self.nearby_devices[idx];
            let keep_working_ipv4 = !promote_to_connected
                && !incoming.is_manual
                && entry.last_error.is_none()
                && entry.port == incoming.port
                && entry.ip_address.parse::<std::net::Ipv4Addr>().is_ok()
                && incoming.ip_address.parse::<std::net::Ipv6Addr>().is_ok();
            entry.id = incoming.id;
            entry.name = incoming.name;
            entry.device_type = incoming.device_type;
            if !keep_working_ipv4 {
                entry.ip_address = incoming.ip_address;
            }
            for cand in incoming.candidate_ips {
                if !cand.trim().is_empty() && !entry.candidate_ips.iter().any(|c| c == &cand) {
                    entry.candidate_ips.push(cand);
                }
            }
            entry.receive_ready = incoming.receive_ready;
            entry.port = incoming.port;
            entry.protocol_version = incoming.protocol_version;
            if incoming.mdns_fullname.is_some() {
                entry.mdns_fullname = incoming.mdns_fullname;
            }
            if incoming.cert_fingerprint.is_some() {
                entry.cert_fingerprint = incoming.cert_fingerprint;
            }
            entry.is_manual = entry.is_manual || incoming.is_manual;

            if promote_to_connected {
                entry.status = ConnectionStatus::Connected;
                entry.last_error = None;
            } else if entry.status == ConnectionStatus::Disconnected {
                entry.status = ConnectionStatus::Discovered;
                entry.last_error = None;
            }
        } else {
            let new_id = incoming.id.clone();
            self.nearby_devices.push(incoming);
            if self.selected_device_id.is_none() {
                self.selected_device_id = Some(new_id);
            }
        }
    }

    fn initiate_device_connect(&mut self, device_id: &str) {
        let Some(dev) = self.nearby_devices.iter_mut().find(|d| d.id == device_id) else {
            return;
        };

        let port = dev.port;
        let is_manual = dev.is_manual;
        let key = dev.id.clone();
        let name_hint = Some(dev.name.clone());
        let candidates = dev.all_candidate_ips();
        // Selalu utamakan fingerprint yang dipin dari daftar Perangkat tepercaya lintas restart!
        let expected_fp = self
            .config
            .pinned_fingerprint_for(&key)
            .or_else(|| dev.cert_fingerprint.clone());
        dev.status = ConnectionStatus::Connecting;
        dev.last_error = None;
        self.diagnostics_target_id = Some(key.clone());

        self.network.connect_to_device_candidates(
            key,
            candidates,
            port,
            is_manual,
            name_hint,
            expected_fp,
            self.config.language,
        );
    }

    fn run_diagnostics_for_current_target(&mut self) {
        let target_dev = self
            .diagnostics_target_id
            .as_deref()
            .and_then(|id| self.nearby_devices.iter().find(|d| d.id == id))
            .or_else(|| {
                self.selected_device_id
                    .as_deref()
                    .and_then(|id| self.nearby_devices.iter().find(|d| d.id == id))
            })
            .or_else(|| self.nearby_devices.first());

        self.diagnostics_running = true;
        if let Some(dev) = target_dev {
            let expected_fp = self
                .config
                .pinned_fingerprint_for(&dev.id)
                .or_else(|| dev.cert_fingerprint.clone());
            self.network.run_connection_diagnostics(
                Some(dev.id.clone()),
                dev.all_candidate_ips(),
                dev.port,
                Some(dev.name.clone()),
                Some(dev.receive_ready),
                expected_fp,
                self.config.language,
            );
        } else if let Some(prev) = self.last_diagnostic.as_ref() {
            let cands = prev
                .technical
                .destination_ip
                .clone()
                .map(|ip| vec![ip])
                .unwrap_or_default();
            let port = prev.technical.destination_port.unwrap_or(self.config.port);
            self.network.run_connection_diagnostics(
                prev.device_id.clone(),
                cands,
                port,
                prev.device_name.clone(),
                None,
                None,
                self.config.language,
            );
        } else {
            self.network.run_connection_diagnostics(
                None,
                Vec::new(),
                self.config.port,
                None,
                None,
                None,
                self.config.language,
            );
        }
    }

    fn start_real_file_transfer(&mut self) {
        let s = tr(self.config.language);
        let Some(target_id) = self.selected_device_id.as_deref() else {
            self.status_banner = Some((s.banner_select_device_first.to_string(), true));
            return;
        };
        let Some(target) = self.nearby_devices.iter().find(|d| d.id == target_id) else {
            return;
        };
        if self.selected_files.is_empty() {
            self.status_banner = Some((s.banner_select_file_first.to_string(), true));
            return;
        }

        let candidates = target.all_candidate_ips();
        let target_id_owned = target.id.clone();
        let target_port = target.port;
        let target_name = target.name.clone();
        let files_to_send = self.selected_files.clone();
        // Verifikasi fingerprint terpin pada setiap koneksi transfer baru (termasuk setelah restart).
        let expected_fp = self
            .config
            .pinned_fingerprint_for(&target_id_owned)
            .or_else(|| target.cert_fingerprint.clone());
        self.diagnostics_target_id = Some(target_id_owned.clone());

        if self
            .network
            .start_file_send_with_diagnostics(
                Some(target_id_owned),
                candidates,
                target_port,
                target_name,
                expected_fp,
                files_to_send,
                self.config.language,
            )
            .is_some()
        {
            self.selected_files.clear();
        } else {
            self.status_banner = Some((friendly_ui_error(self.config.language, "runtime"), true));
        }
    }

    /// Finds the latest discovered LAN IP for a peer (supports resuming after Wi-Fi reconnect / IP change).
    fn latest_ip_for_peer(&self, peer_name: &str) -> Option<IpAddr> {
        self.nearby_devices
            .iter()
            .find(|d| d.name == peer_name)
            .and_then(|d| d.ip_address.parse::<IpAddr>().ok())
    }

    fn resume_interrupted_transfer(&mut self, transfer_id: &str) {
        let lang = self.config.language;
        let peer_name = self
            .active_transfers
            .iter()
            .find(|t| t.transfer_id == transfer_id)
            .map(|t| t.peer_name.clone())
            .unwrap_or_default();
        let override_ip = self.latest_ip_for_peer(&peer_name);

        if self
            .network
            .resume_outbound_transfer(transfer_id, override_ip, lang)
        {
            if let Some(tr_item) = self
                .active_transfers
                .iter_mut()
                .find(|t| t.transfer_id == transfer_id)
            {
                tr_item.status = TransferStatus::Resuming;
                tr_item.detail_message = Some(friendly_progress_detail(
                    lang,
                    TransferStatus::Resuming,
                    tr_item.direction,
                    &tr_item.peer_name,
                    tr_item.current_file_index,
                    tr_item.total_files,
                ));
            }
        } else {
            let msg = if lang == crate::config::AppLanguage::Indonesian {
                "Sesi resume tidak tersedia atau sudah kedaluwarsa. Gunakan 'Ulangi dari awal'."
            } else {
                "Resume session unavailable or expired. Use 'Retry from beginning'."
            };
            self.status_banner = Some((msg.to_string(), true));
        }
    }

    fn retry_interrupted_from_beginning(&mut self, transfer_id: &str) {
        let lang = self.config.language;
        let peer_name = self
            .active_transfers
            .iter()
            .find(|t| t.transfer_id == transfer_id)
            .map(|t| t.peer_name.clone())
            .unwrap_or_default();
        let override_ip = self.latest_ip_for_peer(&peer_name);

        if self
            .network
            .retry_outbound_from_beginning(transfer_id, override_ip, lang)
            .is_some()
        {
            self.active_transfers
                .retain(|t| t.transfer_id != transfer_id);
        } else {
            let msg = if lang == crate::config::AppLanguage::Indonesian {
                "File sumber tidak dapat diakses lagi. Pilih file ulang untuk mengirim."
            } else {
                "Source file is no longer accessible. Re-select files to send again."
            };
            self.status_banner = Some((msg.to_string(), true));
        }
    }

    fn cancel_or_discard_transfer(&mut self, transfer_id: &str) {
        let s = tr(self.config.language);
        let is_interrupted = self
            .active_transfers
            .iter()
            .find(|t| t.transfer_id == transfer_id)
            .is_some_and(|t| t.status.is_interrupted());
        if is_interrupted {
            self.network.discard_outbound_resume(transfer_id);
            self.active_transfers
                .retain(|t| t.transfer_id != transfer_id);
            let msg = if self.config.language == crate::config::AppLanguage::Indonesian {
                "Transfer terputus dibatalkan."
            } else {
                "Interrupted transfer cancelled."
            };
            self.status_banner = Some((msg.to_string(), false));
        } else {
            self.network.cancel_transfer(transfer_id);
            self.status_banner = Some((s.banner_cancelling.to_string(), false));
        }
    }

    /// Mengirim keputusan Accept / Reject untuk permintaan file masuk nyata + opsional Trust device.
    fn resolve_incoming_offer(
        &mut self,
        request_id: &str,
        accepted: bool,
        conflict_resolution: ConflictResolution,
        trust_sender: bool,
    ) {
        let lang = self.config.language;
        let s = tr(lang);
        let Some(pos) = self
            .pending_offers
            .iter()
            .position(|h| h.request.id == request_id)
        else {
            return;
        };

        let handle = self.pending_offers.remove(pos);

        if accepted && trust_sender {
            if let Some(auth_fp) = handle.request.authenticated_fingerprint.clone() {
                let entry = TrustedDevice {
                    device_id: handle.request.sender_id.clone(),
                    device_name: handle.request.sender_name.clone(),
                    device_type: handle.request.sender_type,
                    cert_fingerprint: auth_fp,
                };
                if self.config.trust_device(entry) {
                    self.network.sync_receive_policy(&self.config);
                    self.persist_config();
                    self.status_banner =
                        Some((fmt_device_trusted(lang, &handle.request.sender_name), false));
                }
            }
        }

        let approval = IncomingApproval {
            accepted,
            conflict_resolution,
            save_dir: self.config.receive_folder.clone(),
            reason: if accepted {
                None
            } else {
                Some(s.banner_rejected_by_receiver.to_string())
            },
        };
        let _ = handle.decision_tx.send(approval);

        if self.active_incoming_modal_id.as_deref() == Some(request_id) {
            self.active_incoming_modal_id =
                self.pending_offers.first().map(|h| h.request.id.clone());
        }
    }

    fn navigate_to(&mut self, next: NavPage) {
        if self.active_page != next {
            self.active_page = next;
            self.page_changed_at = Instant::now();
        }
    }

    fn handle_keyboard_navigation(&mut self, ctx: &Context) {
        if self.has_open_modal() {
            return;
        }

        let target = ctx.input(|i| {
            if i.modifiers.alt {
                if i.key_pressed(Key::Num1) {
                    Some(NavPage::Overview)
                } else if i.key_pressed(Key::Num2) {
                    Some(NavPage::Send)
                } else if i.key_pressed(Key::Num3) {
                    Some(NavPage::Receive)
                } else if i.key_pressed(Key::Num4) {
                    Some(NavPage::History)
                } else if i.key_pressed(Key::Num5) {
                    Some(NavPage::Settings)
                } else {
                    None
                }
            } else {
                None
            }
        });

        if let Some(page) = target {
            self.navigate_to(page);
        }
    }

    fn has_open_modal(&self) -> bool {
        self.active_incoming_modal_id.is_some()
            || self.show_manual_connect
            || self.show_rename_dialog
            || self.show_clear_history_confirm
            || self.pending_pairing_device_id.is_some()
            || self.show_my_qr_dialog
            || self.show_pair_by_code_dialog
            || self.show_diagnostics_modal
    }

    fn handle_dropped_files(&mut self, ctx: &Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if dropped.is_empty() {
            return;
        }

        let mut added_count = 0usize;
        for item in dropped {
            if let Some(path) = item.path {
                if path.is_file() && !self.selected_files.iter().any(|f| f.path == path) {
                    self.selected_files.push(SelectedFile::from_path(path));
                    added_count += 1;
                }
            }
        }

        if added_count > 0 {
            self.navigate_to(NavPage::Send);
            self.status_banner = Some((fmt_files_added(self.config.language, added_count), false));
        }
    }

    fn open_file_picker(&mut self) {
        let s = tr(self.config.language);
        if let Some(paths) = rfd::FileDialog::new()
            .set_title(s.picker_select_files)
            .pick_files()
        {
            let mut added = 0usize;
            for path in paths {
                if !self.selected_files.iter().any(|f| f.path == path) {
                    self.selected_files.push(SelectedFile::from_path(path));
                    added += 1;
                }
            }
            if added > 0 {
                self.status_banner = Some((fmt_files_added(self.config.language, added), false));
            }
        }
    }

    fn open_folder_picker(&mut self) {
        let lang = self.config.language;
        let s = tr(lang);
        if let Some(folder) = rfd::FileDialog::new()
            .set_title(s.picker_select_folder)
            .pick_folder()
        {
            let display = folder.display().to_string();
            self.config.receive_folder = folder;
            self.sync_network_settings();
            self.status_banner = Some((fmt_folder_changed(lang, &display), false));
        }
    }

        fn open_send_folder_picker(&mut self) {
        let s = tr(self.config.language);
        if let Some(root_folder) = rfd::FileDialog::new()
            .set_title(s.picker_select_folder)
            .pick_folder()
        {
            let root_name = root_folder
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "folder".to_string());

            let mut added = 0usize;
            collect_folder_files(&root_folder, &root_name, 1, &mut self.selected_files, &mut added);

            if added > 0 {
                self.status_banner = Some((fmt_files_added(self.config.language, added), false));
            }
        }
    }

    fn handle_manual_connect_submit(&mut self) {
        if self.manual_connecting {
            return;
        }
        let s = tr(self.config.language);
        let ip_trimmed = self.manual_ip_input.trim().to_string();
        if ip_trimmed.is_empty() {
            self.manual_connect_error = Some(s.banner_ip_empty.to_string());
            return;
        }
        let Ok(parsed_ip) = ip_trimmed.parse::<IpAddr>() else {
            self.manual_connect_error = Some(s.banner_ip_invalid.to_string());
            return;
        };

        let port = match self.manual_port_input.trim().parse::<u16>() {
            Ok(p) if AppConfig::is_valid_port(p) => p,
            _ => {
                self.manual_connect_error = Some(s.banner_port_invalid.to_string());
                return;
            }
        };

        self.manual_connecting = true;
        self.manual_connect_error = None;
        let target_key = format!("manual-{parsed_ip}-{port}");
        self.network
            .connect_to_device(target_key, parsed_ip, port, true, None);
    }

    fn handle_rename_submit(&mut self) {
        let lang = self.config.language;
        let s = tr(lang);
        let trimmed = self.rename_draft.trim().to_string();
        if trimmed.is_empty() {
            self.rename_error = Some(s.banner_name_empty.to_string());
            return;
        }
        if trimmed.chars().count() > 64 {
            self.rename_error = Some(s.banner_name_too_long.to_string());
            return;
        }

        self.config.device_name = trimmed.clone();
        self.sync_network_settings();
        self.show_rename_dialog = false;
        self.rename_error = None;
        self.status_banner = Some((fmt_device_renamed(lang, &trimmed), false));
    }

    fn render_status_banner(&mut self, ui: &mut egui::Ui, tokens: &ThemeTokens) {
        let Some((message, is_error)) = self.status_banner.clone() else {
            return;
        };
        let s = tr(self.config.language);

        let accent = if is_error {
            tokens.error
        } else {
            tokens.accent_text
        };

        Frame::new()
            .fill(with_alpha(accent, if tokens.is_dark { 24 } else { 18 }))
            .stroke(Stroke::new(1.0_f32, with_alpha(accent, 96)))
            .corner_radius(CornerRadius::same(RADIUS_SM))
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    let icon = if is_error {
                        UiIcon::Alert
                    } else {
                        UiIcon::Info
                    };
                    icon_widget(ui, icon, ICON_SM, accent);

                    let msg_w = (ui.available_width() - if is_error { 130.0 } else { 40.0 }).max(100.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(msg_w, BUTTON_HEIGHT_SM),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_max_width(msg_w);
                            ui.add(
                                Label::new(
                                    RichText::new(&message)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.primary_text),
                                )
                                .wrap(),
                            );
                        },
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icon_button(ui, tokens, UiIcon::Close, s.btn_dismiss_notice, None)
                            .clicked()
                        {
                            self.status_banner = None;
                        }
                        if is_error {
                            let diag_lbl = match self.config.language {
                                crate::config::AppLanguage::Indonesian => "Diagnostik",
                                crate::config::AppLanguage::English => "Diagnose",
                            };
                            if compact_button(ui, tokens, diag_lbl).clicked() {
                                self.show_diagnostics_modal = true;
                            }
                        }
                    });
                });
            });

        ui.add_space(SPACE_MD);
    }
}

impl eframe::App for FileTransferApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.process_network_events();

        if let Some(until) = self.scan_spinner_until {
            let now = Instant::now();
            if now < until {
                ctx.request_repaint_after(until.saturating_duration_since(now));
            } else {
                self.scan_spinner_until = None;
            }
        }

        let lang = self.config.language;
        let s = tr(lang);

        let desired_dark = resolve_is_dark(ctx, self.config.theme);
        let tokens = if desired_dark != self.last_applied_dark {
            self.last_applied_dark = desired_dark;
            apply_theme(ctx, self.config.theme)
        } else {
            ThemeTokens::from_dark_flag(desired_dark)
        };

        self.handle_keyboard_navigation(ctx);
        self.handle_dropped_files(ctx);

        let is_dragging_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // 1. Sidebar responsif (penuh >= 780px, rail ikon < 780px)
        let sidebar_status = if !self.listener_active {
            s.status_connection_issue
        } else if self.config.receive_ready {
            s.status_ready
        } else {
            s.status_paused
        };
        let sidebar_data = SidebarData {
            lang,
            active_page: self.active_page,
            selected_files_count: self.selected_files.len(),
            incoming_requests_count: self.pending_offers.len(),
            listener_active: self.listener_active,
            discovery_enabled: self.config.discovery_enabled,
            port: self.config.port,
            status_label: sidebar_status,
        };
        if let Some(next_page) = render_sidebar(ctx, &tokens, &sidebar_data) {
            self.navigate_to(next_page);
        }

        let elapsed = self.page_changed_at.elapsed().as_secs_f32();
        let page_opacity = if elapsed < 0.12 {
            ctx.request_repaint();
            0.80 + 0.20 * (elapsed / 0.12)
        } else {
            1.0
        };

        // 2. Main Content Workspace dengan margin adaptif
        let pad = if ctx.screen_rect().width() < 700.0 {
            14
        } else {
            CONTENT_PADDING
        };

        let discovery_status_text =
            friendly_discovery_status(lang, &self.discovery_raw_status, self.is_scanning);
        let network_error_text = self
            .network_error_raw
            .as_deref()
            .map(|e| friendly_ui_error(lang, e));

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(tokens.background)
                    .inner_margin(Margin::same(pad)),
            )
            .show(ctx, |ui| {
                let full_canvas = ui.max_rect().expand(pad as f32);
                paint_ambient_backdrop(ui.painter(), full_canvas, &tokens);

                if page_opacity < 1.0 {
                    ui.set_opacity(page_opacity);
                }

                egui::ScrollArea::vertical()
                    .id_salt(("page_scroll", self.active_page))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_status_banner(ui, &tokens);

                        let mut local_device = build_local_device(
                            &self.config.device_id,
                            &self.config.device_name,
                            self.config.port,
                            self.local_ip.as_deref(),
                        );
                        if self.local_ip.is_none() {
                            local_device.ip_address = s.not_connected.to_string();
                        }

                        match self.active_page {
                            NavPage::Overview => {
                                let data = OverviewData {
                                    lang,
                                    local_device: &local_device,
                                    local_short_code: &self.local_short_code,
                                    receive_ready: self.config.receive_ready,
                                    listener_active: self.listener_active,
                                    is_scanning: self.show_scan_spinner(),
                                    discovery_status: &discovery_status_text,
                                    network_error: network_error_text.as_deref(),
                                    nearby_devices: &self.nearby_devices,
                                    trusted_devices: &self.config.trusted_devices,
                                    selected_device_id: self.selected_device_id.as_deref(),
                                    active_transfers: &self.active_transfers,
                                    transfer_history: &self.transfer_history,
                                };
                                if let Some(action) = render_overview(ui, &tokens, &data) {
                                    match action {
                                        OverviewAction::OpenRenameDevice => {
                                            self.rename_draft = self.config.device_name.clone();
                                            self.rename_error = None;
                                            self.show_rename_dialog = true;
                                        }
                                        OverviewAction::ToggleReceiveReady => {
                                            self.config.receive_ready = !self.config.receive_ready;
                                            self.sync_network_settings();
                                        }
                                        OverviewAction::RefreshDevices => {
                                            self.local_ip = detect_local_ipv4();
                                            self.network_error_raw = None;
                                            self.network.refresh_discovery();
                                            self.status_banner = Some((
                                                if self.config.discovery_enabled {
                                                    s.banner_discovery_restarted.to_string()
                                                } else {
                                                    s.banner_discovery_enable_hint.to_string()
                                                },
                                                false,
                                            ));
                                        }
                                        OverviewAction::OpenManualConnect => {
                                            self.show_manual_connect = true;
                                            self.manual_connect_error = None;
                                        }
                                        OverviewAction::OpenDiagnostics => {
                                            self.show_diagnostics_modal = true;
                                            if self.last_diagnostic.is_none() {
                                                self.run_diagnostics_for_current_target();
                                            }
                                        }
                                        OverviewAction::SelectDevice(id) => {
                                            self.selected_device_id = Some(id);
                                        }
                                        OverviewAction::ConnectDevice(id) => {
                                            self.selected_device_id = Some(id.clone());
                                            self.initiate_device_connect(&id);
                                        }
                                        OverviewAction::SendToDevice(id) => {
                                            self.selected_device_id = Some(id);
                                            self.navigate_to(NavPage::Send);
                                        }
                                        OverviewAction::TrustDevice(id) => {
                                            self.trust_nearby_device(&id);
                                        }
                                        OverviewAction::ResumeTransfer(id) => {
                                            self.resume_interrupted_transfer(&id);
                                        }
                                        OverviewAction::RetryTransferFromBeginning(id) => {
                                            self.retry_interrupted_from_beginning(&id);
                                        }
                                        OverviewAction::CancelTransfer(id) => {
                                            self.cancel_or_discard_transfer(&id);
                                        }
                                        OverviewAction::CopiedToClipboard(addr) => {
                                            self.status_banner =
                                                Some((fmt_copied(lang, &addr), false));
                                        }
                                        OverviewAction::OpenHistory => {
                                            self.navigate_to(NavPage::History);
                                        }
                                    }
                                }
                            }
                            NavPage::Send => {
                                let data = SendViewData {
                                    lang,
                                    selected_files: &self.selected_files,
                                    nearby_devices: &self.nearby_devices,
                                    trusted_devices: &self.config.trusted_devices,
                                    selected_device_id: self.selected_device_id.as_deref(),
                                    active_transfers: &self.active_transfers,
                                    is_dragging_files,
                                };
                                if let Some(action) = render_send(ui, &tokens, &data) {
                                    match action {
                                        SendAction::BrowseFiles => self.open_file_picker(),
                                        SendAction::BrowseFolder => self.open_send_folder_picker(),
                                        SendAction::RemoveFile(idx) => {
                                            if idx < self.selected_files.len() {
                                                self.selected_files.remove(idx);
                                            }
                                        }
                                        SendAction::ClearFiles => self.selected_files.clear(),
                                        SendAction::SelectDevice(id) => {
                                            self.selected_device_id = Some(id);
                                        }
                                        SendAction::ConnectDevice(id) => {
                                            self.selected_device_id = Some(id.clone());
                                            self.initiate_device_connect(&id);
                                        }
                                        SendAction::TrustDevice(id) => {
                                            self.trust_nearby_device(&id);
                                        }
                                        SendAction::RefreshDevices => {
                                            self.local_ip = detect_local_ipv4();
                                            self.network.refresh_discovery();
                                            self.status_banner = Some((
                                                if self.config.discovery_enabled {
                                                    s.banner_discovery_restarted.to_string()
                                                } else {
                                                    s.banner_discovery_enable_hint.to_string()
                                                },
                                                false,
                                            ));
                                        }
                                        SendAction::OpenManualConnect => {
                                            self.show_manual_connect = true;
                                            self.manual_connect_error = None;
                                        }
                                        SendAction::CopiedToClipboard(addr) => {
                                            self.status_banner =
                                                Some((fmt_copied(lang, &addr), false));
                                        }
                                        SendAction::StartRealTransfer => {
                                            self.start_real_file_transfer();
                                        }
                                        SendAction::ResumeTransfer(id) => {
                                            self.resume_interrupted_transfer(&id);
                                        }
                                        SendAction::RetryTransferFromBeginning(id) => {
                                            self.retry_interrupted_from_beginning(&id);
                                        }
                                        SendAction::CancelTransfer(id) => {
                                            self.cancel_or_discard_transfer(&id);
                                        }
                                        SendAction::DismissTransfer(id) => {
                                            self.active_transfers
                                                .retain(|t| t.transfer_id != id);
                                        }
                                    }
                                }
                            }
                            NavPage::Receive => {
                                let pending_views: Vec<IncomingTransferRequest> = self
                                    .pending_offers
                                    .iter()
                                    .map(|h| h.request.clone())
                                    .collect();
                                let data = ReceiveViewData {
                                    lang,
                                    local_device: &local_device,
                                    local_short_code: &self.local_short_code,
                                    receive_folder: &self.config.receive_folder,
                                    receive_ready: self.config.receive_ready,
                                    auto_accept_enabled: self.config.auto_accept_enabled,
                                    pending_requests: &pending_views,
                                    active_transfers: &self.active_transfers,
                                };
                                if let Some(action) = render_receive(ui, &tokens, &data) {
                                    match action {
                                        ReceiveAction::ToggleReceiveReady => {
                                            self.config.receive_ready = !self.config.receive_ready;
                                            self.sync_network_settings();
                                        }
                                        ReceiveAction::ChangeReceiveFolder => {
                                            self.open_folder_picker();
                                        }
                                        ReceiveAction::InspectRequest(id) => {
                                            self.active_incoming_modal_id = Some(id);
                                        }
                                        ReceiveAction::AcceptRequest(id) => {
                                            self.resolve_incoming_offer(
                                                &id,
                                                true,
                                                ConflictResolution::Rename,
                                                false,
                                            );
                                        }
                                        ReceiveAction::RejectRequest(id) => {
                                            self.resolve_incoming_offer(
                                                &id,
                                                false,
                                                ConflictResolution::Cancel,
                                                false,
                                            );
                                        }
                                        ReceiveAction::CancelTransfer(id) => {
                                            self.network.cancel_transfer(&id);
                                            self.status_banner =
                                                Some((s.banner_cancelling.to_string(), false));
                                        }
                                        ReceiveAction::DismissTransfer(id) => {
                                            self.active_transfers
                                                .retain(|t| t.transfer_id != id);
                                        }
                                    }
                                }
                            }
                            NavPage::History => {
                                if let Some(action) = render_history(
                                    ui,
                                    &tokens,
                                    lang,
                                    &self.transfer_history,
                                    &mut self.history_filter,
                                    &mut self.history_search,
                                ) {
                                    match action {
                                        HistoryAction::AskClearHistory => {
                                            self.show_clear_history_confirm = true;
                                        }
                                        HistoryAction::CopiedToClipboard(text) => {
                                            self.status_banner =
                                                Some((fmt_copied(lang, &text), false));
                                        }
                                    }
                                }
                            }
                            NavPage::Settings => {
                                let nearby_snapshot = self.nearby_devices.clone();
                                if let Some(action) = render_settings(
                                    ui,
                                    &tokens,
                                    &mut self.config,
                                    &nearby_snapshot,
                                    &mut self.port_input,
                                    &mut self.port_error,
                                    self.transfer_history.len(),
                                ) {
                                    match action {
                                        SettingsAction::ThemeChanged(new_theme) => {
                                            self.config.theme = new_theme;
                                            let applied = apply_theme(ctx, new_theme);
                                            self.last_applied_dark = applied.is_dark;
                                            self.persist_config();
                                            let label = theme_label(self.config.language, new_theme);
                                            self.status_banner = Some((label.to_string(), false));
                                        }
                                        SettingsAction::LanguageChanged(new_lang) => {
                                            self.config.language = new_lang;
                                            self.persist_config();
                                            self.status_banner =
                                                Some((new_lang.label().to_string(), false));
                                        }
                                        SettingsAction::AutoAcceptToggled(enabled) => {
                                            self.config.auto_accept_enabled = enabled;
                                            self.network.sync_receive_policy(&self.config);
                                            self.persist_config();
                                            let msg = if enabled {
                                                s.banner_auto_accept_on
                                            } else {
                                                s.banner_auto_accept_off
                                            };
                                            self.status_banner = Some((msg.to_string(), false));
                                        }
                                        SettingsAction::TrustDevice(id) => {
                                            self.trust_nearby_device(&id);
                                        }
                                        SettingsAction::RemoveTrustedDevice(id) => {
                                            if let Some(removed) =
                                                self.config.remove_trusted_device(&id)
                                            {
                                                self.network.revoke_peer(&removed.cert_fingerprint);
                                                self.network.sync_receive_policy(&self.config);
                                                self.persist_config();
                                                self.status_banner = Some((
                                                    fmt_device_untrusted(
                                                        self.config.language,
                                                        &removed.device_name,
                                                    ),
                                                    false,
                                                ));
                                            }
                                        }
                                        SettingsAction::ShowMyPairingQr => {
                                            self.open_my_qr_dialog();
                                        }
                                        SettingsAction::OpenPairByCode => {
                                            self.pair_code_input.clear();
                                            self.pair_code_error = None;
                                            self.show_pair_by_code_dialog = true;
                                        }
                                        SettingsAction::PickReceiveFolder => {
                                            self.open_folder_picker();
                                        }
                                        SettingsAction::OpenManualConnect => {
                                            self.show_manual_connect = true;
                                            self.manual_connect_error = None;
                                        }
                                        SettingsAction::DiscoveryToggled(enabled) => {
                                            self.network.set_discovery_enabled(enabled);
                                            self.persist_config();
                                        }
                                        SettingsAction::IdentityChanged => {
                                            self.sync_network_settings();
                                        }
                                        SettingsAction::ConfigChanged => {
                                            self.network.sync_receive_policy(&self.config);
                                            self.persist_config();
                                        }
                                        SettingsAction::AskClearHistory => {
                                            self.show_clear_history_confirm = true;
                                        }
                                        SettingsAction::ResetDefaults => {
                                            let keep_id = self.config.device_id.clone();
                                            self.config = AppConfig {
                                                device_id: keep_id,
                                                ..AppConfig::default()
                                            };
                                            self.port_input = self.config.port.to_string();
                                            self.port_error = None;
                                            let applied = apply_theme(ctx, self.config.theme);
                                            self.last_applied_dark = applied.is_dark;
                                            self.sync_network_settings();
                                            self.network
                                                .set_discovery_enabled(self.config.discovery_enabled);
                                            self.status_banner = Some((
                                                tr(self.config.language)
                                                    .banner_settings_reset
                                                    .to_string(),
                                                false,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    });
            });

        // 3. Modal Dialogs
        let active_lang = self.config.language;
        let active_s = tr(active_lang);

        if let Some(modal_id) = self.active_incoming_modal_id.clone() {
            let save_dir = self.config.receive_folder.clone();
            let modal_action = if let Some(handle) = self
                .pending_offers
                .iter_mut()
                .find(|h| h.request.id == modal_id)
            {
                render_incoming_transfer_dialog(
                    ctx,
                    &tokens,
                    active_lang,
                    &mut handle.request,
                    &save_dir,
                )
            } else {
                self.active_incoming_modal_id = None;
                None
            };

            if let Some(action) = modal_action {
                match action {
                    IncomingDialogAction::Accept {
                        conflict_resolution,
                        trust_sender,
                    } => {
                        self.resolve_incoming_offer(
                            &modal_id,
                            true,
                            conflict_resolution,
                            trust_sender,
                        );
                    }
                    IncomingDialogAction::Reject => {
                        self.resolve_incoming_offer(
                            &modal_id,
                            false,
                            ConflictResolution::Cancel,
                            false,
                        );
                    }
                }
            }
        }

        if self.show_manual_connect {
            if let Some(action) = render_manual_connect_dialog(
                ctx,
                &tokens,
                active_lang,
                &mut self.manual_ip_input,
                &mut self.manual_port_input,
                self.manual_connecting,
                self.manual_connect_error.as_deref(),
            ) {
                match action {
                    ManualConnectAction::Connect => self.handle_manual_connect_submit(),
                    ManualConnectAction::Close => {
                        if !self.manual_connecting {
                            self.show_manual_connect = false;
                            self.manual_connect_error = None;
                        }
                    }
                }
            }
        }

        if self.show_rename_dialog {
            if let Some(action) = render_rename_device_dialog(
                ctx,
                &tokens,
                active_lang,
                &mut self.rename_draft,
                self.rename_error.as_deref(),
            ) {
                match action {
                    RenameDeviceAction::Save => self.handle_rename_submit(),
                    RenameDeviceAction::Close => {
                        self.show_rename_dialog = false;
                        self.rename_error = None;
                    }
                }
            }
        }

        if self.show_clear_history_confirm {
            if let Some(action) = render_confirm_dialog(
                ctx,
                &tokens,
                active_lang,
                active_s.dlg_clear_history_title,
                active_s.dlg_clear_history_msg,
                active_s.btn_clear_history,
            ) {
                if matches!(action, ConfirmDialogAction::Confirm) {
                    self.transfer_history.clear();
                    self.status_banner =
                        Some((active_s.banner_history_cleared.to_string(), false));
                }
                self.show_clear_history_confirm = false;
            }
        }

        if let Some(peer_id) = self.pending_pairing_device_id.clone() {
            if let Some(dev) = self.nearby_devices.iter().find(|d| d.id == peer_id).cloned() {
                if let Some(fp) = dev.cert_fingerprint.as_deref() {
                    if let Some(action) = render_pairing_confirm_dialog(
                        ctx,
                        &tokens,
                        active_lang,
                        &dev.name,
                        dev.device_type,
                        &dev.id,
                        fp,
                        &self.local_short_code,
                    ) {
                        match action {
                            PairingConfirmAction::Confirm => self.confirm_trust_device(&peer_id),
                            PairingConfirmAction::Cancel => {}
                        }
                        self.pending_pairing_device_id = None;
                    }
                } else {
                    self.pending_pairing_device_id = None;
                }
            } else {
                self.pending_pairing_device_id = None;
            }
        }

        if self.show_my_qr_dialog {
            let full_fp = self
                .network
                .local_cert_fingerprint()
                .map(|fp| crate::network::tls::format_full_fingerprint(&fp))
                .unwrap_or_else(|| "UNAVAILABLE".to_string());
            if let Some(action) = render_my_qr_dialog(
                ctx,
                &tokens,
                active_lang,
                &self.config.device_name,
                &self.local_short_code,
                &full_fp,
                &self.cached_qr_uri,
                self.cached_qr_matrix.as_ref(),
            ) {
                match action {
                    MyQrDialogAction::CopyCode(_) => {
                        self.status_banner = Some((
                            fmt_copied(
                                active_lang,
                                if active_lang == crate::config::AppLanguage::Indonesian {
                                    "Kode pairing"
                                } else {
                                    "Pairing code"
                                },
                            ),
                            false,
                        ));
                    }
                    MyQrDialogAction::Close => {
                        self.show_my_qr_dialog = false;
                    }
                }
            }
        }

        if self.show_pair_by_code_dialog {
            if let Some(action) = render_pair_by_code_dialog(
                ctx,
                &tokens,
                active_lang,
                &mut self.pair_code_input,
                self.pair_code_error.as_deref(),
            ) {
                match action {
                    PairByCodeAction::VerifyAndConnect(payload) => {
                        self.start_qr_pinned_pairing(payload);
                    }
                    PairByCodeAction::Cancel => {
                        self.show_pair_by_code_dialog = false;
                        self.pair_code_error = None;
                    }
                }
            }
        }

        if self.show_diagnostics_modal {
            let localized_diag = self
                .last_diagnostic
                .as_ref()
                .map(|d| d.relocalized(lang));
            let target_label = localized_diag
                .as_ref()
                .and_then(|d| {
                    d.device_name.clone().or_else(|| {
                        d.technical.destination_ip.as_ref().map(|ip| {
                            format!(
                                "{ip}:{}",
                                d.technical.destination_port.unwrap_or(self.config.port)
                            )
                        })
                    })
                })
                .or_else(|| {
                    self.selected_device_id
                        .as_deref()
                        .and_then(|id| self.nearby_devices.iter().find(|d| d.id == id))
                        .map(|d| format!("{} ({})", d.name, d.endpoint()))
                })
                .unwrap_or_else(|| {
                    if lang == crate::config::AppLanguage::Indonesian {
                        "Jaringan Lokal".to_string()
                    } else {
                        "Local Network".to_string()
                    }
                });

            if let Some(diag_action) = render_connection_diagnostics_dialog(
                ctx,
                &tokens,
                lang,
                localized_diag.as_ref(),
                self.diagnostics_running,
                &target_label,
                &mut self.diagnostics_show_technical,
            ) {
                match diag_action {
                    DiagnosticsDialogAction::RunDiagnostics => {
                        self.run_diagnostics_for_current_target();
                    }
                    DiagnosticsDialogAction::RetryConnection => {
                        if let Some(id) = self
                            .diagnostics_target_id
                            .clone()
                            .or_else(|| self.selected_device_id.clone())
                        {
                            self.show_diagnostics_modal = false;
                            self.initiate_device_connect(&id);
                        } else {
                            self.run_diagnostics_for_current_target();
                        }
                    }
                    DiagnosticsDialogAction::Close => {
                        self.show_diagnostics_modal = false;
                    }
                }
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.persist_config();
        self.network.shutdown();
    }
}

fn collect_folder_files(
    dir: &std::path::Path,
    rel_prefix: &str,
    depth: usize,
    out: &mut Vec<SelectedFile>,
    added: &mut usize,
) {
    const MAX_FOLDER_DEPTH: usize = 20;
    if depth > MAX_FOLDER_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Skip symlinks and Windows junctions to prevent traversal or infinite recursion.
        if file_type.is_symlink() || crate::storage::win_security::is_reparse_point_or_symlink(&path) {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("{rel_prefix}/{name}");

        if file_type.is_dir() {
            collect_folder_files(&path, &rel, depth + 1, out, added);
        } else if file_type.is_file() && !out.iter().any(|f| f.path == path) {
            out.push(SelectedFile::from_path_with_relative(path, Some(rel)));
            *added += 1;
        }
    }
}
