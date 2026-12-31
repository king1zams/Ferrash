//! Sistem lokalisasi terpusat Ferrash Windows (Bahasa Indonesia & English).
//!
//! Seluruh teks antarmuka pengguna dipusatkan di sini dengan UX writing yang natural,
//! singkat, dan bebas istilah teknis (mengacu gaya bahasa AirDrop, Quick Share, PairDrop,
//! dan Snapdrop). Bahasa Indonesia menjadi bahasa default.

use crate::config::{AppLanguage, FileConflictBehavior, ThemeMode};
use crate::models::device::{ConnectionStatus, DeviceType};
use crate::models::transfer::{HistoryFilter, TransferDirection, TransferStatus};
use crate::storage::file_manager::ConflictResolution;

/// Kumpulan seluruh teks statis UI Ferrash Windows untuk satu bahasa.
#[derive(Debug, Clone, Copy)]
pub struct Strings {
    // Navigasi & Sidebar
    pub nav_home: &'static str,
    pub nav_home_hint: &'static str,
    pub nav_send: &'static str,
    pub nav_send_hint: &'static str,
    pub nav_receive: &'static str,
    pub nav_receive_hint: &'static str,
    pub nav_history: &'static str,
    pub nav_history_hint: &'static str,
    pub nav_settings: &'static str,
    pub nav_settings_hint: &'static str,
    pub sidebar_wifi_active: &'static str,
    pub sidebar_discovery_off: &'static str,
    pub sidebar_check_wifi: &'static str,
    pub status_ready: &'static str,
    pub status_paused: &'static str,
    pub status_offline: &'static str,
    pub status_connection_issue: &'static str,

    // Tombol & Aksi Umum
    pub btn_cancel: &'static str,
    pub btn_save: &'static str,
    pub btn_close: &'static str,
    pub btn_accept: &'static str,
    pub btn_accept_replace: &'static str,
    pub btn_review_accept: &'static str,
    pub btn_decline: &'static str,
    pub btn_details: &'static str,
    pub btn_send: &'static str,
    pub btn_send_files: &'static str,
    pub btn_connect: &'static str,
    pub btn_connecting: &'static str,
    pub btn_connect_manually: &'static str,
    pub btn_find_devices: &'static str,
    pub btn_rename: &'static str,
    pub btn_pause: &'static str,
    pub btn_resume: &'static str,
    pub btn_pause_receiving: &'static str,
    pub btn_resume_receiving: &'static str,
    pub btn_choose_files: &'static str,
    pub btn_clear_all: &'static str,
    pub btn_change_folder: &'static str,
    pub btn_clear_history: &'static str,
    pub btn_reset_defaults: &'static str,
    pub btn_view_all_history: &'static str,
    pub btn_enter_address: &'static str,
    pub btn_remove: &'static str,
    pub btn_trust: &'static str,
    pub btn_trusted_badge: &'static str,
    pub btn_selected: &'static str,
    pub btn_enable: &'static str,
    pub btn_on: &'static str,
    pub btn_dismiss_notice: &'static str,

    // Context Menu
    pub ctx_select_device: &'static str,
    pub ctx_send_to_device: &'static str,
    pub ctx_trust_device: &'static str,
    pub ctx_copy_ip: &'static str,
    pub ctx_remove_file: &'static str,
    pub ctx_copy_file_name: &'static str,
    pub ctx_copy_device_name: &'static str,

    // Beranda (Overview)
    pub home_title: &'static str,
    pub home_subtitle: &'static str,
    pub home_this_device: &'static str,
    pub home_nearby_devices: &'static str,
    pub home_no_devices_title: &'static str,
    pub home_no_devices_desc: &'static str,
    pub home_active_transfers: &'static str,
    pub home_recent_activity: &'static str,
    pub home_recent_subtitle: &'static str,
    pub home_no_activity_title: &'static str,
    pub home_no_activity_desc: &'static str,
    pub home_last_sent: &'static str,
    pub home_last_received: &'static str,
    pub home_none_yet: &'static str,
    pub col_device: &'static str,
    pub col_type: &'static str,
    pub col_address: &'static str,
    pub col_status: &'static str,

    // Kirim (Send)
    pub send_title: &'static str,
    pub send_subtitle: &'static str,
    pub send_step_files: &'static str,
    pub send_step_files_sub: &'static str,
    pub send_drop_active: &'static str,
    pub send_drop_idle: &'static str,
    pub send_no_files_title: &'static str,
    pub send_no_files_desc: &'static str,
    pub send_step_device: &'static str,
    pub send_step_device_sub: &'static str,
    pub send_no_devices_title: &'static str,
    pub send_no_devices_desc: &'static str,
    pub send_pick_file_prompt: &'static str,
    pub send_pick_device_prompt: &'static str,
    pub send_ready_hint: &'static str,
    pub send_step_active: &'static str,

    // Terima (Receive)
    pub receive_title: &'static str,
    pub receive_subtitle: &'static str,
    pub receive_status_section: &'static str,
    pub receive_requests_section: &'static str,
    pub receive_requests_sub: &'static str,
    pub receive_requests_sub_auto: &'static str,
    pub receive_empty_title: &'static str,
    pub receive_empty_desc: &'static str,
    pub receive_active_section: &'static str,
    pub receive_save_folder_prefix: &'static str,
    pub receive_verification_code: &'static str,
    pub receive_already_exists: &'static str,

    // Riwayat (History)
    pub history_title: &'static str,
    pub history_subtitle: &'static str,
    pub history_search_hint: &'static str,
    pub history_empty_title: &'static str,
    pub history_empty_desc: &'static str,
    pub history_no_match_title: &'static str,
    pub history_no_match_desc: &'static str,
    pub col_file_name: &'static str,
    pub col_direction: &'static str,
    pub col_size: &'static str,
    pub col_date: &'static str,

    // Pengaturan (Settings)
    pub settings_title: &'static str,
    pub settings_subtitle: &'static str,
    pub settings_general: &'static str,
    pub settings_device_name: &'static str,
    pub settings_device_name_desc: &'static str,
    pub settings_startup: &'static str,
    pub settings_startup_desc: &'static str,
    pub settings_language: &'static str,
    pub settings_language_desc: &'static str,
    pub settings_auto_accept: &'static str,
    pub settings_auto_accept_toggle: &'static str,
    pub settings_auto_accept_desc: &'static str,
    pub settings_trusted_devices: &'static str,
    pub settings_trusted_empty: &'static str,
    pub settings_available_to_trust: &'static str,
    pub settings_transfer_storage: &'static str,
    pub settings_save_folder: &'static str,
    pub settings_duplicate_files: &'static str,
    pub settings_duplicate_files_desc: &'static str,
    pub settings_max_transfers: &'static str,
    pub settings_max_transfers_desc: &'static str,
    pub settings_appearance: &'static str,
    pub settings_theme: &'static str,
    pub settings_theme_desc: &'static str,
    pub settings_network: &'static str,
    pub settings_auto_discover: &'static str,
    pub settings_auto_discover_desc: &'static str,
    pub settings_manual_connect: &'static str,
    pub settings_manual_connect_desc: &'static str,
    pub settings_port: &'static str,
    pub settings_about: &'static str,
    pub settings_about_desc: &'static str,
    pub settings_history_row: &'static str,

    // Dialogs
    pub dlg_incoming_title: &'static str,
    pub dlg_incoming_action_label: &'static str,
    pub dlg_incoming_trust_checkbox: &'static str,
    pub dlg_incoming_trust_hint: &'static str,
    pub dlg_incoming_security_note: &'static str,
    pub dlg_manual_title: &'static str,
    pub dlg_manual_desc: &'static str,
    pub dlg_manual_ip_label: &'static str,
    pub dlg_manual_port_label: &'static str,
    pub dlg_manual_connecting: &'static str,
    pub dlg_rename_title: &'static str,
    pub dlg_rename_desc: &'static str,
    pub dlg_rename_hint: &'static str,
    pub dlg_clear_history_title: &'static str,
    pub dlg_clear_history_msg: &'static str,

    // File Picker & Banners
    pub picker_select_files: &'static str,
    pub picker_select_folder: &'static str,
    pub banner_select_file_first: &'static str,
    pub banner_select_device_first: &'static str,
    pub banner_cancelling: &'static str,
    pub banner_history_cleared: &'static str,
    pub banner_settings_reset: &'static str,
    pub banner_discovery_restarted: &'static str,
    pub banner_discovery_enable_hint: &'static str,
    pub banner_auto_accept_on: &'static str,
    pub banner_auto_accept_off: &'static str,
    pub banner_name_empty: &'static str,
    pub banner_name_too_long: &'static str,
    pub banner_name_invalid_chars: &'static str,
    pub banner_ip_empty: &'static str,
    pub banner_ip_invalid: &'static str,
    pub banner_port_invalid: &'static str,
    pub banner_file_missing: &'static str,
    pub banner_rejected_by_receiver: &'static str,
    pub time_just_now: &'static str,
    pub not_connected: &'static str,
}

const ID_STRINGS: Strings = Strings {
    // Navigasi & Sidebar
    nav_home: "Beranda",
    nav_home_hint: "Beranda (Alt+1)",
    nav_send: "Kirim",
    nav_send_hint: "Kirim file (Alt+2)",
    nav_receive: "Terima",
    nav_receive_hint: "Terima file (Alt+3)",
    nav_history: "Riwayat",
    nav_history_hint: "Riwayat (Alt+4)",
    nav_settings: "Pengaturan",
    nav_settings_hint: "Pengaturan (Alt+5)",
    sidebar_wifi_active: "Wi-Fi aktif",
    sidebar_discovery_off: "Pencarian otomatis nonaktif",
    sidebar_check_wifi: "Periksa koneksi Wi-Fi",
    status_ready: "Siap menerima",
    status_paused: "Penerimaan dijeda",
    status_offline: "Tidak aktif",
    status_connection_issue: "Koneksi bermasalah",

    // Tombol & Aksi Umum
    btn_cancel: "Batalkan",
    btn_save: "Simpan",
    btn_close: "Tutup",
    btn_accept: "Terima",
    btn_accept_replace: "Terima & Ganti",
    btn_review_accept: "Tinjau & Terima",
    btn_decline: "Tolak",
    btn_details: "Detail",
    btn_send: "Kirim",
    btn_send_files: "Kirim file",
    btn_connect: "Sambungkan",
    btn_connecting: "Menghubungkan...",
    btn_connect_manually: "Sambungkan manual",
    btn_find_devices: "Cari perangkat",
    btn_rename: "Ubah nama",
    btn_pause: "Jeda",
    btn_resume: "Lanjutkan",
    btn_pause_receiving: "Jeda penerimaan",
    btn_resume_receiving: "Lanjutkan penerimaan",
    btn_choose_files: "Pilih file",
    btn_clear_all: "Hapus semua",
    btn_change_folder: "Ubah folder",
    btn_clear_history: "Hapus riwayat",
    btn_reset_defaults: "Kembalikan standar",
    btn_view_all_history: "Lihat semua",
    btn_enter_address: "Masukkan alamat",
    btn_remove: "Hapus",
    btn_trust: "Percayai",
    btn_trusted_badge: "Tepercaya",
    btn_selected: "Dipilih",
    btn_enable: "Aktifkan",
    btn_on: "Aktif",
    btn_dismiss_notice: "Tutup",

    // Context Menu
    ctx_select_device: "Pilih perangkat",
    ctx_send_to_device: "Kirim ke perangkat ini",
    ctx_trust_device: "Percayai perangkat ini",
    ctx_copy_ip: "Salin alamat IP",
    ctx_remove_file: "Hapus file",
    ctx_copy_file_name: "Salin nama file",
    ctx_copy_device_name: "Salin nama perangkat",

    // Beranda
    home_title: "Beranda",
    home_subtitle: "Perangkat sekitar di jaringan Wi-Fi dan aktivitas terbaru.",
    home_this_device: "Perangkat ini",
    home_nearby_devices: "Perangkat sekitar",
    home_no_devices_title: "Belum ada perangkat",
    home_no_devices_desc: "Buka Ferrash di perangkat lain pada Wi-Fi yang sama, atau sambungkan manual.",
    home_active_transfers: "Sedang berlangsung",
    home_recent_activity: "Aktivitas terbaru",
    home_recent_subtitle: "File terakhir yang dikirim dan diterima.",
    home_no_activity_title: "Belum ada aktivitas",
    home_no_activity_desc: "File yang dikirim atau diterima akan muncul di sini.",
    home_last_sent: "Terakhir dikirim",
    home_last_received: "Terakhir diterima",
    home_none_yet: "Belum ada",
    col_device: "PERANGKAT",
    col_type: "JENIS",
    col_address: "ALAMAT",
    col_status: "STATUS",

    // Kirim
    send_title: "Kirim",
    send_subtitle: "Pilih file lalu pilih perangkat tujuan di Wi-Fi yang sama.",
    send_step_files: "1. Pilih file",
    send_step_files_sub: "Pilih file dari komputer atau seret langsung ke jendela ini.",
    send_drop_active: "Lepaskan file di sini untuk menambahkannya.",
    send_drop_idle: "Seret foto, video, dokumen, atau arsip ke sini.",
    send_no_files_title: "Belum ada file dipilih",
    send_no_files_desc: "Klik Pilih file atau seret file ke jendela ini.",
    send_step_device: "2. Perangkat tujuan",
    send_step_device_sub: "Pilih perangkat yang sedang aktif di Wi-Fi yang sama.",
    send_no_devices_title: "Belum ada perangkat",
    send_no_devices_desc: "Buka Ferrash di perangkat tujuan pada Wi-Fi yang sama, atau sambungkan manual.",
    send_pick_file_prompt: "Pilih minimal satu file untuk dikirim.",
    send_pick_device_prompt: "Pilih perangkat tujuan dari daftar di atas.",
    send_ready_hint: "File dikirim langsung lewat Wi-Fi tanpa internet.",
    send_step_active: "3. Sedang dikirim",

    // Terima
    receive_title: "Terima",
    receive_subtitle: "Kelola file masuk dan pantau penerimaan.",
    receive_status_section: "Status penerimaan",
    receive_requests_section: "Permintaan masuk",
    receive_requests_sub: "File baru disimpan setelah Anda menekan Terima.",
    receive_requests_sub_auto: "File dari perangkat tepercaya diterima otomatis; perangkat lain tetap butuh persetujuan.",
    receive_empty_title: "Menunggu file masuk",
    receive_empty_desc: "Permintaan dari perangkat lain akan muncul di sini.",
    receive_active_section: "Sedang diterima",
    receive_save_folder_prefix: "Folder simpan:",
    receive_verification_code: "Kode verifikasi:",
    receive_already_exists: "Sudah ada",

    // Riwayat
    history_title: "Riwayat",
    history_subtitle: "Catatan file yang dikirim dan diterima di perangkat ini.",
    history_search_hint: "Cari file atau perangkat...",
    history_empty_title: "Belum ada riwayat",
    history_empty_desc: "File yang selesai, gagal, atau dibatalkan akan tampil di sini.",
    history_no_match_title: "Tidak ditemukan",
    history_no_match_desc: "Coba ubah filter atau kata kunci pencarian.",
    col_file_name: "NAMA FILE",
    col_direction: "ARAH",
    col_size: "UKURAN",
    col_date: "WAKTU",

    // Pengaturan
    settings_title: "Pengaturan",
    settings_subtitle: "Atur nama perangkat, bahasa, penerimaan otomatis, dan penyimpanan.",
    settings_general: "Umum",
    settings_device_name: "Nama perangkat",
    settings_device_name_desc: "Nama yang dilihat perangkat lain di jaringan Wi-Fi.",
    settings_startup: "Buka saat Windows menyala",
    settings_startup_desc: "Jalankan Ferrash otomatis saat komputer dinyalakan.",
    settings_language: "Bahasa",
    settings_language_desc: "Ubah bahasa tampilan Ferrash secara langsung.",
    settings_auto_accept: "Penerimaan Otomatis",
    settings_auto_accept_toggle: "Terima otomatis dari perangkat tepercaya",
    settings_auto_accept_desc: "Terima file langsung tanpa konfirmasi dari perangkat tepercaya. Perangkat baru tetap meminta persetujuan.",
    settings_trusted_devices: "Perangkat tepercaya",
    settings_trusted_empty: "Belum ada perangkat tepercaya. Tandai \"Percayai perangkat ini\" saat menerima file, atau tambahkan perangkat yang terhubung.",
    settings_available_to_trust: "Perangkat terhubung yang dapat dipercaya",
    settings_transfer_storage: "Penyimpanan & pengiriman",
    settings_save_folder: "Folder simpan",
    settings_duplicate_files: "Jika nama file sudah ada",
    settings_duplicate_files_desc: "Tindakan saat menerima file dengan nama yang sama.",
    settings_max_transfers: "Batas pengiriman bersamaan",
    settings_max_transfers_desc: "Jumlah maksimal file yang dikirim bersamaan (1–8).",
    settings_appearance: "Tampilan",
    settings_theme: "Tema",
    settings_theme_desc: "Pilih Gelap, Terang, atau ikuti tema Windows.",
    settings_network: "Jaringan Wi-Fi",
    settings_auto_discover: "Cari perangkat otomatis",
    settings_auto_discover_desc: "Temukan perangkat Ferrash lain di Wi-Fi yang sama secara otomatis.",
    settings_manual_connect: "Sambungkan manual",
    settings_manual_connect_desc: "Masukkan alamat IP perangkat tujuan jika tidak muncul otomatis.",
    settings_port: "Port koneksi",
    settings_about: "Tentang",
    settings_about_desc: "Kirim dan terima file antar perangkat lewat Wi-Fi tanpa internet.",
    settings_history_row: "Riwayat pengiriman",

    // Dialogs
    dlg_incoming_title: "Permintaan file masuk",
    dlg_incoming_action_label: "Jika file sama:",
    dlg_incoming_trust_checkbox: "Percayai perangkat ini",
    dlg_incoming_trust_hint: "Perangkat ini akan masuk daftar Perangkat tepercaya.",
    dlg_incoming_security_note: "File diperiksa kelengkapannya sebelum disimpan ke folder tujuan.",
    dlg_manual_title: "Sambungkan manual",
    dlg_manual_desc: "Masukkan alamat IP perangkat tujuan di Wi-Fi yang sama.",
    dlg_manual_ip_label: "Alamat IP",
    dlg_manual_port_label: "Port",
    dlg_manual_connecting: "Menghubungkan...",
    dlg_rename_title: "Ubah nama perangkat",
    dlg_rename_desc: "Nama ini akan terlihat oleh perangkat lain di jaringan Wi-Fi.",
    dlg_rename_hint: "Contoh: Laptop-Kerja",
    dlg_clear_history_title: "Hapus semua riwayat?",
    dlg_clear_history_msg: "Daftar riwayat akan dihapus. File yang sudah tersimpan di komputer tidak ikut terhapus.",

    // File Picker & Banners
    picker_select_files: "Pilih file untuk dikirim",
    picker_select_folder: "Pilih folder penyimpanan",
    banner_select_file_first: "Pilih minimal satu file terlebih dahulu.",
    banner_select_device_first: "Pilih perangkat tujuan terlebih dahulu.",
    banner_cancelling: "Membatalkan pengiriman...",
    banner_history_cleared: "Riwayat dihapus.",
    banner_settings_reset: "Pengaturan dikembalikan ke standar.",
    banner_discovery_restarted: "Mencari perangkat...",
    banner_discovery_enable_hint: "Aktifkan Cari perangkat otomatis di Pengaturan.",
    banner_auto_accept_on: "Penerimaan otomatis aktif untuk perangkat tepercaya.",
    banner_auto_accept_off: "Penerimaan otomatis dimatikan.",
    banner_name_empty: "Nama perangkat tidak boleh kosong.",
    banner_name_too_long: "Nama perangkat maksimal 64 karakter.",
    banner_name_invalid_chars: "Nama perangkat mengandung karakter tersembunyi atau kontrol yang tidak diizinkan.",
    banner_ip_empty: "Masukkan alamat IP perangkat tujuan.",
    banner_ip_invalid: "Format alamat IP tidak valid. Contoh: 192.168.1.25",
    banner_port_invalid: "Masukkan port antara 1024 sampai 65535.",
    banner_file_missing: "Salah satu file tidak ditemukan. Pilih ulang file Anda.",
    banner_rejected_by_receiver: "Pengiriman ditolak.",
    time_just_now: "Baru saja",
    not_connected: "Tidak terhubung",
};

const EN_STRINGS: Strings = Strings {
    // Navigation & Sidebar
    nav_home: "Home",
    nav_home_hint: "Home (Alt+1)",
    nav_send: "Send",
    nav_send_hint: "Send files (Alt+2)",
    nav_receive: "Receive",
    nav_receive_hint: "Receive files (Alt+3)",
    nav_history: "History",
    nav_history_hint: "History (Alt+4)",
    nav_settings: "Settings",
    nav_settings_hint: "Settings (Alt+5)",
    sidebar_wifi_active: "Wi-Fi active",
    sidebar_discovery_off: "Auto-discovery off",
    sidebar_check_wifi: "Check your Wi-Fi",
    status_ready: "Ready to receive",
    status_paused: "Receiving paused",
    status_offline: "Offline",
    status_connection_issue: "Connection issue",

    // Common Buttons & Actions
    btn_cancel: "Cancel",
    btn_save: "Save",
    btn_close: "Close",
    btn_accept: "Accept",
    btn_accept_replace: "Accept & Replace",
    btn_review_accept: "Review & Accept",
    btn_decline: "Decline",
    btn_details: "Details",
    btn_send: "Send",
    btn_send_files: "Send files",
    btn_connect: "Connect",
    btn_connecting: "Connecting...",
    btn_connect_manually: "Connect manually",
    btn_find_devices: "Find devices",
    btn_rename: "Rename",
    btn_pause: "Pause",
    btn_resume: "Resume",
    btn_pause_receiving: "Pause receiving",
    btn_resume_receiving: "Resume receiving",
    btn_choose_files: "Choose files",
    btn_clear_all: "Clear all",
    btn_change_folder: "Change folder",
    btn_clear_history: "Clear history",
    btn_reset_defaults: "Reset defaults",
    btn_view_all_history: "View all",
    btn_enter_address: "Enter address",
    btn_remove: "Remove",
    btn_trust: "Trust",
    btn_trusted_badge: "Trusted",
    btn_selected: "Selected",
    btn_enable: "Enable",
    btn_on: "On",
    btn_dismiss_notice: "Dismiss",

    // Context Menu
    ctx_select_device: "Select device",
    ctx_send_to_device: "Send to this device",
    ctx_trust_device: "Trust this device",
    ctx_copy_ip: "Copy IP address",
    ctx_remove_file: "Remove file",
    ctx_copy_file_name: "Copy file name",
    ctx_copy_device_name: "Copy device name",

    // Home
    home_title: "Home",
    home_subtitle: "Nearby devices on your Wi-Fi and recent activity.",
    home_this_device: "This device",
    home_nearby_devices: "Nearby devices",
    home_no_devices_title: "No devices found",
    home_no_devices_desc: "Open Ferrash on another device on the same Wi-Fi, or connect manually.",
    home_active_transfers: "In progress",
    home_recent_activity: "Recent activity",
    home_recent_subtitle: "Latest files sent and received.",
    home_no_activity_title: "No recent activity",
    home_no_activity_desc: "Files you send or receive will show up here.",
    home_last_sent: "Last sent",
    home_last_received: "Last received",
    home_none_yet: "None yet",
    col_device: "DEVICE",
    col_type: "TYPE",
    col_address: "ADDRESS",
    col_status: "STATUS",

    // Send
    send_title: "Send",
    send_subtitle: "Pick files and choose a device on the same Wi-Fi.",
    send_step_files: "1. Choose files",
    send_step_files_sub: "Pick files from your PC or drag and drop them here.",
    send_drop_active: "Drop files here to add them.",
    send_drop_idle: "Drag photos, videos, documents, or archives here.",
    send_no_files_title: "No files selected",
    send_no_files_desc: "Click Choose files or drop files into this window.",
    send_step_device: "2. Send to",
    send_step_device_sub: "Choose a device on the same Wi-Fi network.",
    send_no_devices_title: "No devices found",
    send_no_devices_desc: "Open Ferrash on the other device on the same Wi-Fi, or connect manually.",
    send_pick_file_prompt: "Choose at least one file to send.",
    send_pick_device_prompt: "Select a device from the list above.",
    send_ready_hint: "Files transfer directly over Wi-Fi without internet.",
    send_step_active: "3. Sending",

    // Receive
    receive_title: "Receive",
    receive_subtitle: "Manage incoming files and track active transfers.",
    receive_status_section: "Receiving status",
    receive_requests_section: "Incoming requests",
    receive_requests_sub: "Files are only saved after you click Accept.",
    receive_requests_sub_auto: "Files from trusted devices are accepted automatically; new devices still ask first.",
    receive_empty_title: "Waiting for files",
    receive_empty_desc: "Incoming requests from other devices will appear here.",
    receive_active_section: "Receiving",
    receive_save_folder_prefix: "Save to:",
    receive_verification_code: "Verification code:",
    receive_already_exists: "Exists",

    // History
    history_title: "History",
    history_subtitle: "Files you've sent and received on this device.",
    history_search_hint: "Search files or devices...",
    history_empty_title: "No history yet",
    history_empty_desc: "Completed, failed, and cancelled transfers will appear here.",
    history_no_match_title: "No matching items",
    history_no_match_desc: "Try a different filter or search term.",
    col_file_name: "FILE NAME",
    col_direction: "DIRECTION",
    col_size: "SIZE",
    col_date: "TIME",

    // Settings
    settings_title: "Settings",
    settings_subtitle: "Manage your device name, language, auto accept, and storage.",
    settings_general: "General",
    settings_device_name: "Device name",
    settings_device_name_desc: "Name shown to nearby devices on your Wi-Fi.",
    settings_startup: "Open at startup",
    settings_startup_desc: "Launch Ferrash automatically when Windows starts.",
    settings_language: "Language",
    settings_language_desc: "Switch the app language right away.",
    settings_auto_accept: "Auto Accept",
    settings_auto_accept_toggle: "Auto-accept from trusted devices",
    settings_auto_accept_desc: "Save files automatically from devices you trust. New devices always ask first.",
    settings_trusted_devices: "Trusted devices",
    settings_trusted_empty: "No trusted devices yet. Check \"Trust this device\" when accepting a file, or trust a connected device below.",
    settings_available_to_trust: "Connected devices you can trust",
    settings_transfer_storage: "Storage & transfers",
    settings_save_folder: "Save folder",
    settings_duplicate_files: "If a file already exists",
    settings_duplicate_files_desc: "Choose what happens when an incoming file has the same name.",
    settings_max_transfers: "Max parallel transfers",
    settings_max_transfers_desc: "Maximum files transferred at the same time (1–8).",
    settings_appearance: "Appearance",
    settings_theme: "Theme",
    settings_theme_desc: "Choose Dark, Light, or match Windows.",
    settings_network: "Wi-Fi Network",
    settings_auto_discover: "Find devices automatically",
    settings_auto_discover_desc: "Discover nearby Ferrash devices on the same Wi-Fi.",
    settings_manual_connect: "Connect manually",
    settings_manual_connect_desc: "Use an IP address if a device doesn't appear automatically.",
    settings_port: "Connection port",
    settings_about: "About",
    settings_about_desc: "Send and receive files over Wi-Fi without cloud or internet.",
    settings_history_row: "Transfer history",

    // Dialogs
    dlg_incoming_title: "Incoming files",
    dlg_incoming_action_label: "If file exists:",
    dlg_incoming_trust_checkbox: "Trust this device",
    dlg_incoming_trust_hint: "Adds this device to your Trusted devices list.",
    dlg_incoming_security_note: "Files are checked before being saved to your folder.",
    dlg_manual_title: "Connect manually",
    dlg_manual_desc: "Enter the IP address of the device on the same Wi-Fi.",
    dlg_manual_ip_label: "IP address",
    dlg_manual_port_label: "Port",
    dlg_manual_connecting: "Connecting...",
    dlg_rename_title: "Rename device",
    dlg_rename_desc: "This name is shown to nearby devices on your Wi-Fi.",
    dlg_rename_hint: "e.g. Work-Laptop",
    dlg_clear_history_title: "Clear all history?",
    dlg_clear_history_msg: "This clears the list in Ferrash. Saved files on your computer won't be deleted.",

    // File Picker & Banners
    picker_select_files: "Choose files to send",
    picker_select_folder: "Choose save folder",
    banner_select_file_first: "Choose at least one file first.",
    banner_select_device_first: "Select a device first.",
    banner_cancelling: "Cancelling transfer...",
    banner_history_cleared: "History cleared.",
    banner_settings_reset: "Settings reset to defaults.",
    banner_discovery_restarted: "Looking for devices...",
    banner_discovery_enable_hint: "Turn on Find devices automatically in Settings.",
    banner_auto_accept_on: "Auto accept turned on for trusted devices.",
    banner_auto_accept_off: "Auto accept turned off.",
    banner_name_empty: "Device name can't be empty.",
    banner_name_too_long: "Device name must be 64 characters or fewer.",
    banner_name_invalid_chars: "Device name contains disallowed hidden, BiDi, or control characters.",
    banner_ip_empty: "Enter the device's IP address.",
    banner_ip_invalid: "Invalid IP address. Example: 192.168.1.25",
    banner_port_invalid: "Enter a port between 1024 and 65535.",
    banner_file_missing: "One of the files couldn't be found. Please choose it again.",
    banner_rejected_by_receiver: "Transfer declined.",
    time_just_now: "Just now",
    not_connected: "Not connected",
};

/// Mengambil tabel string UI statis sesuai bahasa aktif (zero allocation).
pub fn tr(lang: AppLanguage) -> &'static Strings {
    match lang {
        AppLanguage::Indonesian => &ID_STRINGS,
        AppLanguage::English => &EN_STRINGS,
    }
}

pub fn theme_label(lang: AppLanguage, mode: ThemeMode) -> &'static str {
    match (lang, mode) {
        (AppLanguage::Indonesian, ThemeMode::Dark) => "Gelap",
        (AppLanguage::Indonesian, ThemeMode::Light) => "Terang",
        (AppLanguage::Indonesian, ThemeMode::System) => "Ikuti sistem",
        (AppLanguage::English, ThemeMode::Dark) => "Dark",
        (AppLanguage::English, ThemeMode::Light) => "Light",
        (AppLanguage::English, ThemeMode::System) => "System",
    }
}

pub fn conflict_behavior_label(lang: AppLanguage, b: FileConflictBehavior) -> &'static str {
    match (lang, b) {
        (AppLanguage::Indonesian, FileConflictBehavior::Ask) => "Tanyakan setiap kali",
        (AppLanguage::Indonesian, FileConflictBehavior::Rename) => "Simpan keduanya",
        (AppLanguage::Indonesian, FileConflictBehavior::Replace) => "Ganti file lama",
        (AppLanguage::Indonesian, FileConflictBehavior::Skip) => "Lewati file sama",
        (AppLanguage::English, FileConflictBehavior::Ask) => "Ask every time",
        (AppLanguage::English, FileConflictBehavior::Rename) => "Keep both",
        (AppLanguage::English, FileConflictBehavior::Replace) => "Replace existing",
        (AppLanguage::English, FileConflictBehavior::Skip) => "Skip duplicates",
    }
}

pub fn conflict_resolution_label(lang: AppLanguage, r: ConflictResolution) -> &'static str {
    match (lang, r) {
        (AppLanguage::Indonesian, ConflictResolution::Rename) => "Simpan keduanya",
        (AppLanguage::Indonesian, ConflictResolution::Replace) => "Ganti file lama",
        (AppLanguage::Indonesian, ConflictResolution::Cancel) => "Batalkan",
        (AppLanguage::English, ConflictResolution::Rename) => "Keep both",
        (AppLanguage::English, ConflictResolution::Replace) => "Replace existing",
        (AppLanguage::English, ConflictResolution::Cancel) => "Cancel",
    }
}

pub fn device_type_label(lang: AppLanguage, dt: DeviceType) -> &'static str {
    match (lang, dt) {
        (_, DeviceType::Windows) => "Windows",
        (_, DeviceType::Android) => "Android",
        (AppLanguage::Indonesian, DeviceType::Other) => "Perangkat lain",
        (AppLanguage::English, DeviceType::Other) => "Other",
    }
}

pub fn connection_status_label(lang: AppLanguage, st: ConnectionStatus) -> &'static str {
    match (lang, st) {
        (AppLanguage::Indonesian, ConnectionStatus::Discovered) => "Tersedia",
        (AppLanguage::Indonesian, ConnectionStatus::Connecting) => "Menghubungkan",
        (AppLanguage::Indonesian, ConnectionStatus::Connected) => "Terhubung",
        (AppLanguage::Indonesian, ConnectionStatus::Disconnected) => "Terputus",
        (AppLanguage::English, ConnectionStatus::Discovered) => "Available",
        (AppLanguage::English, ConnectionStatus::Connecting) => "Connecting",
        (AppLanguage::English, ConnectionStatus::Connected) => "Connected",
        (AppLanguage::English, ConnectionStatus::Disconnected) => "Disconnected",
    }
}

pub fn transfer_status_label(lang: AppLanguage, st: TransferStatus) -> &'static str {
    match (lang, st) {
        (AppLanguage::Indonesian, TransferStatus::Waiting) => "Menunggu persetujuan",
        (AppLanguage::Indonesian, TransferStatus::Connecting) => "Menyiapkan",
        (AppLanguage::Indonesian, TransferStatus::Transferring) => "Memproses",
        (AppLanguage::Indonesian, TransferStatus::Paused) => "Dijeda",
        (AppLanguage::Indonesian, TransferStatus::Interrupted) => "Transfer terputus",
        (AppLanguage::Indonesian, TransferStatus::Resuming) => "Melanjutkan transfer",
        (AppLanguage::Indonesian, TransferStatus::Verifying) => "Memeriksa file",
        (AppLanguage::Indonesian, TransferStatus::Completed) => "Selesai",
        (AppLanguage::Indonesian, TransferStatus::Failed) => "Gagal",
        (AppLanguage::Indonesian, TransferStatus::Cancelled) => "Dibatalkan",
        (AppLanguage::English, TransferStatus::Waiting) => "Waiting for approval",
        (AppLanguage::English, TransferStatus::Connecting) => "Preparing",
        (AppLanguage::English, TransferStatus::Transferring) => "In progress",
        (AppLanguage::English, TransferStatus::Paused) => "Paused",
        (AppLanguage::English, TransferStatus::Interrupted) => "Transfer interrupted",
        (AppLanguage::English, TransferStatus::Resuming) => "Resuming transfer",
        (AppLanguage::English, TransferStatus::Verifying) => "Checking file",
        (AppLanguage::English, TransferStatus::Completed) => "Done",
        (AppLanguage::English, TransferStatus::Failed) => "Failed",
        (AppLanguage::English, TransferStatus::Cancelled) => "Cancelled",
    }
}

pub fn transfer_status_for_direction(
    lang: AppLanguage,
    st: TransferStatus,
    dir: TransferDirection,
) -> &'static str {
    match (lang, st, dir) {
        (AppLanguage::Indonesian, TransferStatus::Connecting, TransferDirection::Sent) => {
            "Siap mengirim"
        }
        (AppLanguage::Indonesian, TransferStatus::Connecting, TransferDirection::Received) => {
            "Menyiapkan"
        }
        (AppLanguage::Indonesian, TransferStatus::Transferring, TransferDirection::Sent) => {
            "Mengirim file"
        }
        (AppLanguage::Indonesian, TransferStatus::Transferring, TransferDirection::Received) => {
            "Menerima file"
        }
        (AppLanguage::English, TransferStatus::Connecting, TransferDirection::Sent) => {
            "Ready to send"
        }
        (AppLanguage::English, TransferStatus::Connecting, TransferDirection::Received) => {
            "Preparing"
        }
        (AppLanguage::English, TransferStatus::Transferring, TransferDirection::Sent) => {
            "Sending file"
        }
        (AppLanguage::English, TransferStatus::Transferring, TransferDirection::Received) => {
            "Receiving file"
        }
        _ => transfer_status_label(lang, st),
    }
}

pub fn transfer_direction_label(lang: AppLanguage, dir: TransferDirection) -> &'static str {
    match (lang, dir) {
        (AppLanguage::Indonesian, TransferDirection::Sent) => "Terkirim",
        (AppLanguage::Indonesian, TransferDirection::Received) => "Diterima",
        (AppLanguage::English, TransferDirection::Sent) => "Sent",
        (AppLanguage::English, TransferDirection::Received) => "Received",
    }
}

pub fn history_filter_label(lang: AppLanguage, filter: HistoryFilter) -> &'static str {
    match (lang, filter) {
        (AppLanguage::Indonesian, HistoryFilter::All) => "Semua",
        (AppLanguage::Indonesian, HistoryFilter::Sent) => "Terkirim",
        (AppLanguage::Indonesian, HistoryFilter::Received) => "Diterima",
        (AppLanguage::Indonesian, HistoryFilter::Failed) => "Gagal",
        (AppLanguage::English, HistoryFilter::All) => "All",
        (AppLanguage::English, HistoryFilter::Sent) => "Sent",
        (AppLanguage::English, HistoryFilter::Received) => "Received",
        (AppLanguage::English, HistoryFilter::Failed) => "Failed",
    }
}

// PARAMETERIZED FORMATTERS (Natural Indonesian & English)

pub fn fmt_code_badge(lang: AppLanguage, code: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Kode {code}"),
        AppLanguage::English => format!("Code {code}"),
    }
}

pub fn fmt_files_and_size(lang: AppLanguage, count: usize, size: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{count} file  •  {size}"),
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("{count} {unit}  •  {size}")
        }
    }
}

pub fn fmt_ready_to_send(lang: AppLanguage, count: usize, size: &str, device: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Siap mengirim {count} file ({size}) ke {device}"),
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("Ready to send {count} {unit} ({size}) to {device}")
        }
    }
}

pub fn fmt_eta_remaining(lang: AppLanguage, eta: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Sisa {eta}"),
        AppLanguage::English => format!("{eta} left"),
    }
}

pub fn fmt_incoming_summary(lang: AppLanguage, first: &str, extra: usize) -> String {
    match lang {
        AppLanguage::Indonesian => {
            if extra == 0 {
                first.to_string()
            } else {
                format!("{first} (+{extra} lainnya)")
            }
        }
        AppLanguage::English => {
            if extra == 0 {
                first.to_string()
            } else {
                format!("{first} (+{extra} more)")
            }
        }
    }
}

pub fn fmt_incoming_from_row(
    lang: AppLanguage,
    sender: &str,
    code: &str,
    count: usize,
    size: &str,
    conflicts: usize,
) -> String {
    match lang {
        AppLanguage::Indonesian => {
            let dup = if conflicts > 0 {
                format!("  •  {conflicts} file sama")
            } else {
                String::new()
            };
            format!("Dari {sender}  •  Kode {code}  •  {count} file ({size}){dup}")
        }
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            let dup = if conflicts > 0 {
                format!("  •  {conflicts} duplicate")
            } else {
                String::new()
            };
            format!("From {sender}  •  Code {code}  •  {count} {unit} ({size}){dup}")
        }
    }
}

pub fn fmt_incoming_dialog_intro(lang: AppLanguage, sender: &str, count: usize, size: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{sender} ingin mengirim {count} file ({size})."),
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("{sender} wants to send {count} {unit} ({size}).")
        }
    }
}

pub fn fmt_conflict_warning(lang: AppLanguage, conflicts: usize) -> String {
    match lang {
        AppLanguage::Indonesian => {
            format!("{conflicts} file dengan nama sama sudah ada di folder tujuan.")
        }
        AppLanguage::English => {
            if conflicts == 1 {
                "1 file with the same name already exists in this folder.".to_string()
            } else {
                format!("{conflicts} files with the same name already exist in this folder.")
            }
        }
    }
}

pub fn fmt_port_hint(lang: AppLanguage, min_port: u16) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Ubah hanya jika diperlukan ({min_port}–65535)."),
        AppLanguage::English => format!("Only change if needed ({min_port}–65535)."),
    }
}

pub fn fmt_version(lang: AppLanguage, version: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Versi {version}"),
        AppLanguage::English => format!("Version {version}"),
    }
}

pub fn fmt_history_count(lang: AppLanguage, count: usize) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{count} catatan pada sesi ini."),
        AppLanguage::English => {
            let unit = if count == 1 { "item" } else { "items" };
            format!("{count} {unit} in this session.")
        }
    }
}

pub fn fmt_connected_to(lang: AppLanguage, name: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Terhubung ke {name}."),
        AppLanguage::English => format!("Connected to {name}."),
    }
}

pub fn fmt_connecting_to(lang: AppLanguage, target: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Menghubungkan ke {target}..."),
        AppLanguage::English => format!("Connecting to {target}..."),
    }
}

pub fn fmt_device_trusted(lang: AppLanguage, name: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{name} ditambahkan ke Perangkat tepercaya."),
        AppLanguage::English => format!("{name} added to Trusted devices."),
    }
}

pub fn fmt_device_untrusted(lang: AppLanguage, name: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{name} dihapus dari Perangkat tepercaya."),
        AppLanguage::English => format!("{name} removed from Trusted devices."),
    }
}

pub fn fmt_auto_accepted(lang: AppLanguage, sender: &str, summary: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("File diterima otomatis dari {sender}: {summary}"),
        AppLanguage::English => format!("Auto-accepted from {sender}: {summary}"),
    }
}

pub fn fmt_incoming_banner(lang: AppLanguage, sender: &str, count: usize) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{sender} ingin mengirim {count} file."),
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("{sender} wants to send {count} {unit}.")
        }
    }
}

pub fn fmt_transfer_done(lang: AppLanguage, dir: TransferDirection, summary: &str) -> String {
    match (lang, dir) {
        (AppLanguage::Indonesian, TransferDirection::Sent) => format!("File terkirim: {summary}"),
        (AppLanguage::Indonesian, TransferDirection::Received) => {
            format!("File diterima: {summary}")
        }
        (AppLanguage::English, TransferDirection::Sent) => format!("File sent: {summary}"),
        (AppLanguage::English, TransferDirection::Received) => {
            format!("File received: {summary}")
        }
    }
}

pub fn fmt_sending_to(lang: AppLanguage, target: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Mengirim ke {target}..."),
        AppLanguage::English => format!("Sending to {target}..."),
    }
}

pub fn fmt_copied(lang: AppLanguage, value: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Disalin: {value}"),
        AppLanguage::English => format!("Copied: {value}"),
    }
}

pub fn fmt_device_renamed(lang: AppLanguage, name: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Nama perangkat diubah menjadi {name}."),
        AppLanguage::English => format!("Device renamed to {name}."),
    }
}

pub fn fmt_folder_changed(lang: AppLanguage, path: &str) -> String {
    match lang {
        AppLanguage::Indonesian => format!("Folder simpan diubah ke {path}"),
        AppLanguage::English => format!("Save folder changed to {path}"),
    }
}

pub fn fmt_files_added(lang: AppLanguage, count: usize) -> String {
    match lang {
        AppLanguage::Indonesian => format!("{count} file ditambahkan."),
        AppLanguage::English => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("Added {count} {unit}.")
        }
    }
}

pub fn friendly_discovery_status(lang: AppLanguage, raw: &str, scanning: bool) -> String {
    let lower = raw.to_ascii_lowercase();
    let disabled = lower.contains("disabled") || lower.contains("nonaktif");
    match lang {
        AppLanguage::Indonesian => {
            if disabled {
                "Pencarian otomatis nonaktif.".to_string()
            } else if scanning {
                "Mencari perangkat...".to_string()
            } else {
                "Pencarian perangkat dijeda.".to_string()
            }
        }
        AppLanguage::English => {
            if disabled {
                "Auto-discovery is off.".to_string()
            } else if scanning {
                "Looking for devices...".to_string()
            } else {
                "Discovery paused.".to_string()
            }
        }
    }
}

pub fn friendly_progress_detail(
    lang: AppLanguage,
    status: TransferStatus,
    direction: TransferDirection,
    peer_name: &str,
    current_index: usize,
    total_files: usize,
) -> String {
    match (lang, status) {
        (AppLanguage::Indonesian, TransferStatus::Connecting) => match direction {
            TransferDirection::Sent => format!("Siap mengirim ke {peer_name}..."),
            TransferDirection::Received => format!("Menyiapkan penerimaan dari {peer_name}..."),
        },
        (AppLanguage::Indonesian, TransferStatus::Waiting) => {
            format!("Menunggu {peer_name} menerima...")
        }
        (AppLanguage::Indonesian, TransferStatus::Transferring) => {
            let verb = if direction == TransferDirection::Sent {
                "Mengirim"
            } else {
                "Menerima"
            };
            if total_files > 1 {
                format!("{verb} file {current_index} dari {total_files}...")
            } else {
                format!("{verb} file...")
            }
        }
        (AppLanguage::Indonesian, TransferStatus::Paused) => "Transfer dijeda.".to_string(),
        (AppLanguage::Indonesian, TransferStatus::Interrupted) => "Transfer terputus. Dapat dilanjutkan dari bagian terakhir.".to_string(),
        (AppLanguage::Indonesian, TransferStatus::Resuming) => "Melanjutkan transfer dari bagian terakhir...".to_string(),
        (AppLanguage::Indonesian, TransferStatus::Verifying) => "Memeriksa file...".to_string(),
        (AppLanguage::Indonesian, TransferStatus::Completed) => match direction {
            TransferDirection::Sent => "File terkirim.".to_string(),
            TransferDirection::Received => "File diterima.".to_string(),
        },
        (AppLanguage::Indonesian, TransferStatus::Cancelled) => "Pengiriman dibatalkan.".to_string(),
        (AppLanguage::Indonesian, TransferStatus::Failed) => "Pengiriman gagal.".to_string(),

        (AppLanguage::English, TransferStatus::Connecting) => match direction {
            TransferDirection::Sent => format!("Preparing to send to {peer_name}..."),
            TransferDirection::Received => format!("Preparing to receive from {peer_name}..."),
        },
        (AppLanguage::English, TransferStatus::Waiting) => {
            format!("Waiting for {peer_name} to accept...")
        }
        (AppLanguage::English, TransferStatus::Transferring) => {
            let verb = if direction == TransferDirection::Sent {
                "Sending"
            } else {
                "Receiving"
            };
            if total_files > 1 {
                format!("{verb} file {current_index} of {total_files}...")
            } else {
                format!("{verb} file...")
            }
        }
        (AppLanguage::English, TransferStatus::Paused) => "Transfer paused.".to_string(),
        (AppLanguage::English, TransferStatus::Interrupted) => "Transfer interrupted. Ready to resume from last verified offset.".to_string(),
        (AppLanguage::English, TransferStatus::Resuming) => "Resuming transfer from last verified offset...".to_string(),
        (AppLanguage::English, TransferStatus::Verifying) => "Checking file...".to_string(),
        (AppLanguage::English, TransferStatus::Completed) => match direction {
            TransferDirection::Sent => "File sent.".to_string(),
            TransferDirection::Received => "File received.".to_string(),
        },
        (AppLanguage::English, TransferStatus::Cancelled) => "Transfer cancelled.".to_string(),
        (AppLanguage::English, TransferStatus::Failed) => "Transfer failed.".to_string(),
    }
}

/// Menerjemahkan error teknis backend menjadi kalimat natural yang jelas (ID / EN).
pub fn friendly_ui_error(lang: AppLanguage, raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let id = lang == AppLanguage::Indonesian;

    if lower.contains("permission denied") || lower.contains("access is denied") {
        if id {
            "Akses penyimpanan diperlukan."
        } else {
            "Storage permission is required."
        }
    } else if lower.contains("connection refused") || lower.contains("could not connect") {
        if id {
            "Tidak dapat terhubung ke perangkat."
        } else {
            "Couldn't connect to this device."
        }
    } else if lower.contains("timed out") || lower.contains("timeout") {
        if id {
            "Koneksi terlalu lama. Coba lagi."
        } else {
            "Connection timed out. Try again."
        }
    } else if lower.contains("not found")
        || lower.contains("cannot open")
        || lower.contains("cannot read")
    {
        if id {
            "File tidak ditemukan."
        } else {
            "File not found."
        }
    } else if lower.contains("already in use") {
        if id {
            "Port sedang dipakai aplikasi lain. Ubah port di Pengaturan."
        } else {
            "Port is already in use. Choose another port in Settings."
        }
    } else if lower.contains("unreachable") {
        if id {
            "Perangkat tidak terjangkau. Pastikan keduanya di Wi-Fi yang sama."
        } else {
            "Device unreachable. Make sure both are on the same Wi-Fi."
        }
    } else if lower.contains("fingerprint") || lower.contains("mitm") || lower.contains("tls") {
        if id {
            "Identitas perangkat tidak dapat diverifikasi. Coba sambungkan ulang."
        } else {
            "Couldn't verify this device. Try connecting again."
        }
    } else if lower.contains("sha-256")
        || lower.contains("integrity")
        || lower.contains("incomplete")
    {
        if id {
            "File tidak lengkap atau rusak. Coba kirim ulang."
        } else {
            "File is incomplete or damaged. Try sending it again."
        }
    } else if lower.contains("already exists") {
        if id {
            "File dengan nama yang sama sudah ada di folder tujuan."
        } else {
            "A file with that name already exists."
        }
    } else if lower.contains("paused") {
        if id {
            "Perangkat tujuan sedang menjeda penerimaan."
        } else {
            "The other device has paused receiving."
        }
    } else if lower.contains("same device") || lower.contains("own computer") {
        if id {
            "Tidak dapat mengirim ke perangkat yang sama."
        } else {
            "You can't connect to this same device."
        }
    } else if lower.contains("rejected")
        || lower.contains("declined")
        || lower.contains("ditolak")
    {
        if id {
            "Pengiriman ditolak oleh penerima."
        } else {
            "Transfer was declined."
        }
    } else if lower.contains("cancelled") || lower.contains("dibatalkan") {
        if id {
            "Pengiriman dibatalkan."
        } else {
            "Transfer cancelled."
        }
    } else if lower.contains("interrupted")
        || lower.contains("disconnected")
        || lower.contains("closed")
        || lower.contains("broken pipe")
        || lower.contains("reset")
    {
        if id {
            "Koneksi terputus. Coba lagi."
        } else {
            "Connection lost. Try again."
        }
    } else if lower.contains("mdns") || lower.contains("discovery") {
        if id {
            "Pencarian otomatis bermasalah. Coba sambungkan manual."
        } else {
            "Auto-discovery had an issue. Try connecting manually."
        }
    } else if lower.contains("incompatible") || lower.contains("version") {
        if id {
            "Versi Ferrash tidak cocok. Perbarui aplikasi terlebih dahulu."
        } else {
            "Ferrash versions don't match. Update the app and try again."
        }
    } else if id {
        "Terjadi kendala. Coba lagi."
    } else {
        "Something went wrong. Try again."
    }
    .to_string()
}
