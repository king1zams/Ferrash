//! Pengontrol jaringan Ferrash (`NetworkManager`) — Discovery mDNS dan TLS File Transfer Engine.
//!
//! Menyatukan Tokio runtime background, TLS 1.3 identity, mDNS discovery, TCP/TLS listener,
//! sender/receiver streaming tasks, dan pembatalan transfer tanpa pernah memblokir GUI thread.

pub mod connection;
pub mod diagnostics;
pub mod discovery;
pub mod errors;
pub mod pairing;
pub mod protocol;
pub mod protocol_v2;
pub mod receiver;
pub mod resume;
pub mod sender;
pub mod state_machine;
pub mod tls;
pub mod transfer;
pub mod v2_engine;

use crate::config::{AppConfig, AppLanguage};
use crate::models::transfer::SelectedFile;
use crate::network::connection::{
    spawn_dual_protocol_listener, CancelRegistry, ConnectionEvent, ListenerHandle, LocalIdentity,
};
use crate::network::diagnostics::{
    classify_ferrash_error, connect_and_handshake_with_diagnostics, run_read_only_diagnostics,
    ConnectionDiagnostic, DiagnosticErrorCode, TechnicalDiagnosticDetails,
};
use crate::network::discovery::{
    DiscoveryEvent, DiscoveryService, DISCOVERY_EVENT_CHANNEL_CAP,
};
use crate::network::protocol_v2::{FileEntryV2, PREFERRED_CHUNK_BYTES};
use crate::network::resume::{
    OutboundResumeStatus, OutboundResumeStore, PersistedOutboundResume, ResumeStore,
};
use crate::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use crate::network::tls::TlsIdentity;
use crate::network::transfer::TransferEvent;
use crate::network::v2_engine::{
    run_v2_resume_file, run_v2_send_transfer_with_store, ClientResumeHandle,
    CompositeCancelRegistry, ConnectionLimits, ReceivePolicy,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

/// Event jaringan & transfer gabungan yang di-poll non-blocking oleh UI di `app.rs`.
pub enum NetworkEvent {
    Discovery(DiscoveryEvent),
    Connection(ConnectionEvent),
    Transfer(TransferEvent),
}

/// Mengelola background Tokio runtime, TLS 1.3 (v2 ALPN + v1 legacy), mDNS discovery,
/// background `ReceivePolicy`, connection limits, resume store, dan transfer file.
pub struct NetworkManager {
    runtime: Option<Runtime>,
    tls_identity: Option<TlsIdentity>,
    discovery: Option<DiscoveryService>,
    discovery_enabled: bool,
    identity_tx: watch::Sender<LocalIdentity>,
    policy_tx: watch::Sender<Arc<ReceivePolicy>>,
    limits: ConnectionLimits,
    listener_handle: Option<ListenerHandle>,
    cancel_registry: CancelRegistry,
    composite_cancel: CompositeCancelRegistry,
    resume_store: ResumeStore,
    outbound_resume_store: OutboundResumeStore,
    active_resume_ids: Arc<Mutex<HashSet<String>>>,
    event_rx: mpsc::UnboundedReceiver<NetworkEvent>,
    event_tx: mpsc::UnboundedSender<NetworkEvent>,
    repaint_ctx: Option<egui::Context>,
}

impl NetworkManager {
    /// Memulai Tokio runtime, sertifikat TLS 1.3 lokal (DPAPI), listener v2/v1, dan mDNS discovery.
    pub fn start(
        identity: LocalIdentity,
        discovery_enabled: bool,
        repaint_ctx: Option<egui::Context>,
    ) -> (Self, String) {
        let default_policy = ReceivePolicy {
            receive_ready: identity.receive_ready,
            auto_accept_enabled: false,
            trusted_devices: Vec::new(),
            receive_folder: identity.receive_folder.clone(),
            auto_accept_conflict_resolution: crate::storage::file_manager::ConflictResolution::Rename,
            max_concurrent_transfers: 3,
        };
        Self::start_with_policy(identity, default_policy, discovery_enabled, repaint_ctx)
    }

    pub fn start_with_policy(
        mut identity: LocalIdentity,
        initial_policy: ReceivePolicy,
        discovery_enabled: bool,
        repaint_ctx: Option<egui::Context>,
    ) -> (Self, String) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let identity_dir = AppConfig::app_data_dir();
        let (tls_identity, short_code) =
            match TlsIdentity::load_or_generate(&identity.device_id, &identity_dir) {
                Ok(tls) => {
                    identity.cert_fingerprint = tls.fingerprint_hex.clone();
                    let code = tls.short_code.clone();
                    (Some(tls), code)
                }
                Err(err) => {
                    let _ = event_tx.send(NetworkEvent::Connection(ConnectionEvent::ListenerFailed {
                        port: identity.listen_port,
                        error: err.to_string(),
                    }));
                    (None, "UNAVAILABLE".to_string())
                }
            };

        let limits = ConnectionLimits::new(initial_policy.max_concurrent_transfers as usize);
        let (identity_tx, _identity_rx) = watch::channel(identity.clone());
        let (policy_tx, _policy_rx) = watch::channel(Arc::new(initial_policy));
        let cancel_registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
        let composite_cancel = CompositeCancelRegistry::new();
        let resume_dir = identity_dir.join("resume");
        let resume_store = ResumeStore::new(resume_dir.clone());
        let outbound_resume_store = OutboundResumeStore::new(resume_dir);
        let active_resume_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

        let runtime = Builder::new_multi_thread()
            .worker_threads(3)
            .thread_name("ferrash-net")
            .enable_all()
            .build()
            .ok();

        let mut manager = Self {
            runtime,
            tls_identity,
            discovery: None,
            discovery_enabled,
            identity_tx,
            policy_tx,
            limits,
            listener_handle: None,
            cancel_registry,
            composite_cancel,
            resume_store,
            outbound_resume_store,
            active_resume_ids,
            event_rx,
            event_tx,
            repaint_ctx,
        };

        if manager.runtime.is_none() {
            let _ =
                manager
                    .event_tx
                    .send(NetworkEvent::Connection(ConnectionEvent::ListenerFailed {
                        port: identity.listen_port,
                        error: "Failed to start Tokio async networking runtime.".to_string(),
                    }));
            return (manager, short_code);
        }

        // 1. Jalankan TLS 1.3 listener (menangani handshake & incoming transfer).
        manager.restart_listener(identity.listen_port);

        // 2. Jalankan mDNS discovery jika aktif.
        if discovery_enabled {
            manager.start_discovery();
        } else {
            let _ = manager
                .event_tx
                .send(NetworkEvent::Discovery(DiscoveryEvent::StatusChanged {
                    scanning: false,
                    message: "Discovery disabled in Settings".to_string(),
                }));
        }

        (manager, short_code)
    }

    /// Mengembalikan fingerprint SHA-256 penuh sertifikat TLS lokal (64 hex) jika tersedia.
    pub fn local_cert_fingerprint(&self) -> Option<String> {
        self.tls_identity
            .as_ref()
            .map(|id| id.fingerprint_hex.clone())
    }

    /// Mengambil semua event jaringan & transfer yang sudah masuk tanpa memblokir GUI thread.
    pub fn poll_events(&mut self) -> Vec<NetworkEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.event_rx.try_recv() {
            events.push(ev);
        }
        events
    }

    /// Memperbarui identitas & preferensi lokal (nama, port, folder simpan, status siap terima).
    pub fn sync_local_settings(
        &mut self,
        device_name: String,
        port: u16,
        receive_folder: PathBuf,
        receive_ready: bool,
    ) {
        let prev = self.identity_tx.borrow().clone();
        if prev.device_name == device_name
            && prev.listen_port == port
            && prev.receive_folder == receive_folder
            && prev.receive_ready == receive_ready
        {
            return;
        }

        let updated = LocalIdentity {
            device_name,
            listen_port: port,
            receive_folder,
            receive_ready,
            ..prev.clone()
        };
        let _ = self.identity_tx.send(updated.clone());

        if prev.listen_port != port {
            self.restart_listener(port);
        }

        if self.discovery_enabled
            && (prev.device_name != updated.device_name
                || prev.listen_port != updated.listen_port
                || prev.receive_ready != updated.receive_ready)
        {
            if let Some(disc) = self.discovery.as_mut() {
                if let Err(err) = disc.register_local(&updated) {
                    let _ = self
                        .event_tx
                        .send(NetworkEvent::Discovery(DiscoveryEvent::Error(err)));
                }
            }
        }
    }

    /// Publishes an immutable `ReceivePolicy` snapshot atomically to background receiver tasks (V1-06).
    pub fn sync_receive_policy(&self, config: &AppConfig) {
        let _ = self.policy_tx.send(Arc::new(ReceivePolicy::from_config(config)));
    }

    /// Immediately revokes a peer's active transfers and persisted resume tokens.
    pub fn revoke_peer(&self, peer_fingerprint: &str) {
        self.composite_cancel.cancel_by_peer(peer_fingerprint);
        self.resume_store.invalidate_peer(peer_fingerprint);
    }

    /// Mengaktifkan atau menonaktifkan mDNS device discovery secara dinamis.
    pub fn set_discovery_enabled(&mut self, enabled: bool) {
        if self.discovery_enabled == enabled {
            return;
        }
        self.discovery_enabled = enabled;

        if enabled {
            self.start_discovery();
        } else {
            if let Some(mut disc) = self.discovery.take() {
                disc.shutdown();
            }
            let _ = self
                .event_tx
                .send(NetworkEvent::Discovery(DiscoveryEvent::StatusChanged {
                    scanning: false,
                    message: "Discovery disabled in Settings".to_string(),
                }));
        }
    }

    /// Memulai ulang query mDNS browse untuk menyegarkan daftar perangkat sekitar.
    pub fn refresh_discovery(&mut self) {
        if !self.discovery_enabled {
            let _ = self
                .event_tx
                .send(NetworkEvent::Discovery(DiscoveryEvent::StatusChanged {
                    scanning: false,
                    message: "Enable Device discovery in Settings to scan LAN".to_string(),
                }));
            return;
        }

        let identity = self.identity_tx.borrow().clone();
        if self.discovery.is_none() {
            self.start_discovery();
            return;
        }

        let disc_tx = self.spawn_discovery_forwarder();
        if let (Some(rt), Some(disc)) = (self.runtime.as_ref(), self.discovery.as_mut()) {
            let _ = disc.register_local(&identity);
            if let Err(err) = disc.start_browsing(
                rt.handle(),
                identity.device_id,
                disc_tx,
                self.repaint_ctx.clone(),
            ) {
                let _ = self
                    .event_tx
                    .send(NetworkEvent::Discovery(DiscoveryEvent::Error(err)));
            }
        }
    }

    /// Menjalankan koneksi TCP + TLS 1.3 + handshake protokol Ferrash secara asynchronous.
    pub fn connect_to_device(
        &self,
        target_key: String,
        ip: IpAddr,
        port: u16,
        is_manual: bool,
        expected_fingerprint: Option<String>,
    ) {
        self.connect_to_device_candidates(
            target_key,
            vec![ip.to_string()],
            port,
            is_manual,
            None,
            expected_fingerprint,
            AppLanguage::English,
        );
    }

    /// Connects across ordered candidate IPs (IPv6->IPv4 fallback) and emits structured `ConnectionDiagnostic`.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_to_device_candidates(
        &self,
        target_key: String,
        candidates: Vec<String>,
        port: u16,
        is_manual: bool,
        device_name_hint: Option<String>,
        expected_fingerprint: Option<String>,
        lang: AppLanguage,
    ) {
        let primary_ip = candidates.first().cloned().unwrap_or_default();
        let Some(rt) = self.runtime.as_ref() else {
            let diag = ConnectionDiagnostic::from_code(
                lang,
                format!("conn-{}", &Uuid::new_v4().to_string()[..8]),
                Some(target_key.clone()),
                device_name_hint,
                DiagnosticErrorCode::TcpSocketError,
                TechnicalDiagnosticDetails {
                    destination_ip: (!primary_ip.is_empty()).then_some(primary_ip.clone()),
                    destination_port: Some(port),
                    ..Default::default()
                },
                "Networking runtime is not available.",
            );
            let _ = self.event_tx.send(NetworkEvent::Connection(
                ConnectionEvent::HandshakeCompleted {
                    target_key,
                    target_ip: primary_ip,
                    target_port: port,
                    is_manual,
                    result: Err(diag.title.clone()),
                    diagnostic: Some(Box::new(diag)),
                },
            ));
            return;
        };

        let local = self.identity_tx.borrow().clone();
        let client_tls = self.tls_identity.clone();
        let tx = self.event_tx.clone();
        let ctx = self.repaint_ctx.clone();

        rt.spawn(async move {
            let (result, diagnostic) = match connect_and_handshake_with_diagnostics(
                &candidates,
                port,
                &local,
                is_manual,
                Some(target_key.clone()),
                device_name_hint,
                expected_fingerprint,
                client_tls.as_ref(),
                lang,
            )
            .await
            {
                Ok((dev, _is_v2, diag)) => (Ok(dev), Some(Box::new(diag))),
                Err(err_diag) => {
                    let msg = err_diag.title.clone();
                    (Err(msg), Some(err_diag))
                }
            };
            let _ = tx.send(NetworkEvent::Connection(
                ConnectionEvent::HandshakeCompleted {
                    target_key,
                    target_ip: primary_ip,
                    target_port: port,
                    is_manual,
                    result,
                    diagnostic,
                },
            ));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    /// Runs safe, read-only connection diagnostics against a target device without initiating any transfer.
    #[allow(clippy::too_many_arguments)]
    pub fn run_connection_diagnostics(
        &self,
        target_key: Option<String>,
        candidates: Vec<String>,
        port: u16,
        device_name_hint: Option<String>,
        advertised_ready: Option<bool>,
        expected_fingerprint: Option<String>,
        lang: AppLanguage,
    ) {
        let Some(rt) = self.runtime.as_ref() else {
            return;
        };
        let local = self.identity_tx.borrow().clone();
        let client_tls = self.tls_identity.clone();
        let tx = self.event_tx.clone();
        let ctx = self.repaint_ctx.clone();

        rt.spawn(async move {
            let diag = run_read_only_diagnostics(
                &candidates,
                port,
                target_key.clone(),
                device_name_hint,
                advertised_ready,
                expected_fingerprint,
                &local,
                client_tls.as_ref(),
                lang,
            )
            .await;
            let _ = tx.send(NetworkEvent::Connection(
                ConnectionEvent::DiagnosticsCompleted {
                    target_key,
                    diagnostic: Box::new(diag),
                },
            ));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    /// Memulai pengiriman satu atau banyak file secara streaming di atas TLS 1.3 (ALPN v2 dengan fallback v1).
    /// Mengembalikan `transfer_id` yang dapat dipakai untuk melacak progress atau membatalkan transfer.
    pub fn start_file_send(
        &self,
        target_ip: IpAddr,
        target_port: u16,
        target_name: String,
        expected_fingerprint: Option<String>,
        files: Vec<SelectedFile>,
    ) -> Option<String> {
        self.start_file_send_with_diagnostics(
            None,
            vec![target_ip.to_string()],
            target_port,
            target_name,
            expected_fingerprint,
            files,
            AppLanguage::English,
        )
    }

    /// Starts a file transfer with candidate IP fallback and emits structured `ConnectionDiagnostic` on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn start_file_send_with_diagnostics(
        &self,
        target_device_id: Option<String>,
        candidates: Vec<String>,
        target_port: u16,
        target_name: String,
        expected_fingerprint: Option<String>,
        files: Vec<SelectedFile>,
        lang: AppLanguage,
    ) -> Option<String> {
        let rt = self.runtime.as_ref()?;
        let transfer_id = format!("tx-{}", Uuid::new_v4());
        let local = self.identity_tx.borrow().clone();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Ok(mut guard) = self.cancel_registry.lock() {
            guard.insert(transfer_id.clone(), cancel_tx);
        }

        let transfer_tx = self.spawn_transfer_forwarder();
        let event_tx = self.event_tx.clone();
        let registry = self.cancel_registry.clone();
        let outbound_store = self.outbound_resume_store.clone();
        let id_for_cleanup = transfer_id.clone();
        let ctx = self.repaint_ctx.clone();
        let client_tls = self.tls_identity.clone();

        let transfer_id_task = transfer_id.clone();
        rt.spawn(async move {
            // Validate & order candidates first so invalid/unscoped addresses produce exact diagnostics.
            let ordered = match crate::network::diagnostics::parse_and_order_candidates(&candidates, target_port) {
                Ok(list) => list,
                Err((code, detail)) => {
                    let diag = ConnectionDiagnostic::from_code(
                        lang,
                        transfer_id_task.clone(),
                        target_device_id.clone(),
                        Some(target_name.clone()),
                        code,
                        TechnicalDiagnosticDetails {
                            destination_ip: candidates.first().cloned(),
                            destination_port: Some(target_port),
                            ..Default::default()
                        },
                        detail,
                    );
                    let _ = event_tx.send(NetworkEvent::Connection(
                        ConnectionEvent::DiagnosticsCompleted {
                            target_key: target_device_id,
                            diagnostic: Box::new(diag.clone()),
                        },
                    ));
                    let _ = transfer_tx.send(TransferEvent::Failed {
                        transfer_id: transfer_id_task,
                        direction: crate::models::transfer::TransferDirection::Sent,
                        peer_name: target_name,
                        summary_name: files.first().map(|f| f.name.clone()).unwrap_or_default(),
                        total_bytes: files.iter().fold(0u64, |acc, f| acc.saturating_add(f.size_bytes)),
                        error: diag.title,
                    });
                    if let Ok(mut guard) = registry.lock() {
                        guard.remove(&id_for_cleanup);
                    }
                    if let Some(c) = ctx {
                        c.request_repaint();
                    }
                    return;
                }
            };

            let target_ip = ordered[0].socket_addr.ip();
            let ordered_raw: Vec<String> = ordered.iter().map(|c| c.raw.clone()).collect();

            // Try Protocol v2 first; fall back cleanly to v1 ONLY if peer did not negotiate ALPN ferrash/2.
            let v2_outcome = run_v2_send_transfer_with_store(
                transfer_id_task.clone(),
                target_ip,
                target_port,
                target_name.clone(),
                expected_fingerprint.clone(),
                files.clone(),
                local.clone(),
                client_tls.clone(),
                PREFERRED_CHUNK_BYTES as u32,
                cancel_rx.clone(),
                transfer_tx.clone(),
                ctx.clone(),
                Some(outbound_store),
                target_device_id.clone(),
                ordered_raw,
            )
            .await;

            if let Some(ferr) = v2_outcome.error.as_ref() {
                if ferr.code == crate::network::errors::ErrorCode::UnsupportedVersion {
                    let req = SendTransferRequest {
                        transfer_id: transfer_id_task,
                        target_ip,
                        target_port,
                        target_name,
                        expected_fingerprint,
                        files,
                        local,
                    };
                    run_send_transfer_with_identity(req, client_tls, cancel_rx, transfer_tx, ctx).await;
                } else {
                    let diag_code = classify_ferrash_error(ferr);
                    let diag = ConnectionDiagnostic::from_code(
                        lang,
                        transfer_id_task,
                        target_device_id.clone(),
                        Some(target_name),
                        diag_code,
                        TechnicalDiagnosticDetails {
                            destination_ip: Some(target_ip.to_string()),
                            address_family: Some(if target_ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string()),
                            destination_port: Some(target_port),
                            attempted_candidates: ordered.iter().map(|c| format!("{} ({})", c.raw, c.address_family)).collect(),
                            os_error: Some(ferr.message.clone()),
                            ..Default::default()
                        },
                        ferr.to_string(),
                    );
                    let _ = event_tx.send(NetworkEvent::Connection(
                        ConnectionEvent::DiagnosticsCompleted {
                            target_key: target_device_id,
                            diagnostic: Box::new(diag),
                        },
                    ));
                    if let Some(c) = ctx {
                        c.request_repaint();
                    }
                }
            }

            if let Ok(mut guard) = registry.lock() {
                guard.remove(&id_for_cleanup);
            }
        });

        Some(transfer_id)
    }

    /// Loads persisted outbound resumable sessions recovered after app restart / crash.
    pub fn load_recovered_outbound_resumes(&self) -> Vec<PersistedOutboundResume> {
        self.outbound_resume_store.load_recovered_sessions()
    }

    /// Resumes an interrupted outbound transfer from its last validated offset on the receiver.
    /// Race-safe: rejects concurrent resume attempts for the same `transfer_id`.
    pub fn resume_outbound_transfer(
        &self,
        transfer_id: &str,
        override_ip: Option<IpAddr>,
        lang: AppLanguage,
    ) -> bool {
        let Some(rt) = self.runtime.as_ref() else {
            return false;
        };
        let Some(record) = self.outbound_resume_store.get(transfer_id) else {
            return false;
        };
        let Some(file_index) = record.next_uncompleted_file_index() else {
            self.outbound_resume_store.remove(transfer_id);
            return false;
        };

        // Guard against simultaneous double-Resume clicks or Resume+Cancel races.
        {
            let Ok(mut active) = self.active_resume_ids.lock() else {
                return false;
            };
            if !active.insert(transfer_id.to_string()) {
                return false;
            }
        }

        let target_ip = override_ip.or_else(|| record.target_ip.parse::<IpAddr>().ok());
        let Some(resolved_ip) = target_ip else {
            if let Ok(mut active) = self.active_resume_ids.lock() {
                active.remove(transfer_id);
            }
            return false;
        };

        let handle = ClientResumeHandle {
            transfer_id: record.transfer_id.clone(),
            resume_token: record.resume_token.clone(),
            manifest_sha256: record.manifest_sha256.clone(),
            target_ip: resolved_ip,
            target_port: record.target_port,
            target_name: record.target_name.clone(),
            expected_fingerprint: record.expected_fingerprint.clone(),
            files: record
                .files
                .iter()
                .map(|f| {
                    (
                        SelectedFile {
                            path: f.path.clone(),
                            name: f.name.clone(),
                            size_bytes: f.expected_size,
                            relative_path: f.relative_path.clone(),
                        },
                        FileEntryV2 {
                            index: f.file_index,
                            name: f.name.clone(),
                            size_bytes: f.expected_size,
                            relative_path: f.relative_path.clone(),
                        },
                    )
                })
                .collect(),
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Ok(mut guard) = self.cancel_registry.lock() {
            guard.insert(transfer_id.to_string(), cancel_tx);
        }

        self.outbound_resume_store.update_state(
            transfer_id,
            record.transferred_bytes,
            None,
            OutboundResumeStatus::Resuming,
            None,
        );

        let local = self.identity_tx.borrow().clone();
        let client_tls = self.tls_identity.clone();
        let transfer_tx = self.spawn_transfer_forwarder();
        let event_tx = self.event_tx.clone();
        let registry = self.cancel_registry.clone();
        let active_ids = self.active_resume_ids.clone();
        let outbound_store = self.outbound_resume_store.clone();
        let ctx = self.repaint_ctx.clone();
        let tid = transfer_id.to_string();
        let target_dev_id = record.target_device_id.clone();

        rt.spawn(async move {
            let outcome = run_v2_resume_file(
                &handle,
                file_index,
                local,
                client_tls,
                PREFERRED_CHUNK_BYTES as u32,
                cancel_rx,
                transfer_tx,
                ctx.clone(),
            )
            .await;

            if (outcome.error.is_none()
                && outcome.final_state == crate::network::state_machine::V2TransferState::Completed)
                || outcome.final_state == crate::network::state_machine::V2TransferState::Cancelled
            {
                outbound_store.remove(&tid);
            } else if let Some(ferr) = outcome.error.as_ref() {
                if outcome.resume_handle.is_some() {
                    outbound_store.update_state(
                        &tid,
                        record.transferred_bytes,
                        None,
                        OutboundResumeStatus::Interrupted,
                        Some(ferr.to_string()),
                    );
                } else {
                    // Non-resumable validation error (source changed / partial corrupted / expired)
                    outbound_store.remove(&tid);
                }
                let diag_code = classify_ferrash_error(ferr);
                let diag = ConnectionDiagnostic::from_code(
                    lang,
                    tid.clone(),
                    target_dev_id,
                    Some(handle.target_name.clone()),
                    diag_code,
                    TechnicalDiagnosticDetails {
                        destination_ip: Some(handle.target_ip.to_string()),
                        address_family: Some(if handle.target_ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string()),
                        destination_port: Some(handle.target_port),
                        os_error: Some(ferr.message.clone()),
                        ..Default::default()
                    },
                    ferr.to_string(),
                );
                let _ = event_tx.send(NetworkEvent::Connection(
                    ConnectionEvent::DiagnosticsCompleted {
                        target_key: diag.device_id.clone(),
                        diagnostic: Box::new(diag),
                    },
                ));
            }

            if let Ok(mut guard) = registry.lock() {
                guard.remove(&tid);
            }
            if let Ok(mut active) = active_ids.lock() {
                active.remove(&tid);
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });

        true
    }

    /// Discards the interrupted resume session and restarts a fresh transfer from byte 0.
    pub fn retry_outbound_from_beginning(
        &self,
        transfer_id: &str,
        override_ip: Option<IpAddr>,
        lang: AppLanguage,
    ) -> Option<String> {
        let record = self.outbound_resume_store.get(transfer_id)?;
        self.cancel_transfer(transfer_id);
        self.outbound_resume_store.remove(transfer_id);

        let files: Vec<SelectedFile> = record
            .files
            .iter()
            .map(|f| SelectedFile::from_path_with_relative(f.path.clone(), f.relative_path.clone()))
            .collect();
        if files.is_empty() {
            return None;
        }
        let mut candidates = Vec::new();
        if let Some(ip) = override_ip {
            candidates.push(ip.to_string());
        }
        if !candidates.contains(&record.target_ip) {
            candidates.push(record.target_ip.clone());
        }
        for c in &record.candidate_ips {
            if !candidates.contains(c) {
                candidates.push(c.clone());
            }
        }
        self.start_file_send_with_diagnostics(
            record.target_device_id,
            candidates,
            record.target_port,
            record.target_name,
            record.expected_fingerprint,
            files,
            lang,
        )
    }

    /// Discards persisted resume metadata (and cancels any active task) when the user clicks Cancel.
    pub fn discard_outbound_resume(&self, transfer_id: &str) {
        self.cancel_transfer(transfer_id);
        self.outbound_resume_store.remove(transfer_id);
    }

    /// Memicu pembatalan transfer (baik pengiriman maupun penerimaan) secara aman.
    pub fn cancel_transfer(&self, transfer_id: &str) {
        self.composite_cancel.cancel_by_transfer_id(transfer_id);
        if let Ok(guard) = self.cancel_registry.lock() {
            for (k, cancel_tx) in guard.iter() {
                if k == transfer_id || k.ends_with(&format!(":{transfer_id}")) {
                    let _ = cancel_tx.send(true);
                }
            }
        }
    }

    /// Menghentikan semua transfer aktif, TLS listener, mDNS daemon, dan Tokio runtime secara bersih.
    pub fn shutdown(&mut self) {
        self.composite_cancel.cancel_all();
        if let Ok(guard) = self.cancel_registry.lock() {
            for cancel_tx in guard.values() {
                let _ = cancel_tx.send(true);
            }
        }
        if let Some(handle) = self.listener_handle.take() {
            let _ = handle.shutdown_tx.send(true);
        }
        if let Some(mut disc) = self.discovery.take() {
            disc.shutdown();
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }

    fn restart_listener(&mut self, port: u16) {
        if let Some(prev) = self.listener_handle.take() {
            let _ = prev.shutdown_tx.send(true);
            // Wait briefly for the previous listener socket to release the port (avoids EADDRINUSE race).
            if let Some(rt) = self.runtime.as_ref() {
                rt.block_on(async {
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), prev.stopped_rx).await;
                });
            }
        }

        let (Some(rt), Some(tls)) = (self.runtime.as_ref(), self.tls_identity.clone()) else {
            return;
        };

        let conn_tx = self.spawn_connection_forwarder();
        let transfer_tx = self.spawn_transfer_forwarder();
        let handle = spawn_dual_protocol_listener(
            rt.handle(),
            port,
            tls,
            self.identity_tx.subscribe(),
            self.policy_tx.subscribe(),
            self.limits.clone(),
            self.cancel_registry.clone(),
            self.composite_cancel.clone(),
            self.resume_store.clone(),
            conn_tx,
            transfer_tx,
            self.repaint_ctx.clone(),
        );
        self.listener_handle = Some(handle);
    }

    fn start_discovery(&mut self) {
        let Some(rt) = self.runtime.as_ref() else {
            return;
        };

        let identity = self.identity_tx.borrow().clone();
        match DiscoveryService::new() {
            Ok(mut disc) => {
                if let Err(err) = disc.register_local(&identity) {
                    let _ = self
                        .event_tx
                        .send(NetworkEvent::Discovery(DiscoveryEvent::Error(err)));
                }
                let disc_tx = self.spawn_discovery_forwarder();
                if let Err(err) = disc.start_browsing(
                    rt.handle(),
                    identity.device_id,
                    disc_tx,
                    self.repaint_ctx.clone(),
                ) {
                    let _ = self
                        .event_tx
                        .send(NetworkEvent::Discovery(DiscoveryEvent::Error(err)));
                }
                self.discovery = Some(disc);
            }
            Err(err) => {
                let _ = self
                    .event_tx
                    .send(NetworkEvent::Discovery(DiscoveryEvent::Error(err)));
            }
        }
    }

    fn spawn_discovery_forwarder(&self) -> mpsc::Sender<DiscoveryEvent> {
        let (tx, mut rx) = mpsc::channel(DISCOVERY_EVENT_CHANNEL_CAP);
        let out = self.event_tx.clone();
        if let Some(rt) = self.runtime.as_ref() {
            rt.spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if out.send(NetworkEvent::Discovery(ev)).is_err() {
                        break;
                    }
                }
            });
        }
        tx
    }

    fn spawn_connection_forwarder(&self) -> mpsc::UnboundedSender<ConnectionEvent> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let out = self.event_tx.clone();
        if let Some(rt) = self.runtime.as_ref() {
            rt.spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if out.send(NetworkEvent::Connection(ev)).is_err() {
                        break;
                    }
                }
            });
        }
        tx
    }

    fn spawn_transfer_forwarder(&self) -> mpsc::UnboundedSender<TransferEvent> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let out = self.event_tx.clone();
        if let Some(rt) = self.runtime.as_ref() {
            rt.spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if out.send(NetworkEvent::Transfer(ev)).is_err() {
                        break;
                    }
                }
            });
        }
        tx
    }
}

impl Drop for NetworkManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}
