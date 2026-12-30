# Folder Icons

Letakkan file ikon aplikasi (`.png` atau `.ico`) di folder ini.

Pada Tahap 1, ikon di dalam UI (logo, perangkat Windows/Android, pengaturan)
digambar langsung sebagai ikon vektor di `src/ui/components.rs` agar selalu tajam
dan otomatis mengikuti warna tema (Dark/Light mode).

Pada Tahap 6 (Build Windows), kita bisa menaruh `app_icon.ico` di folder ini
untuk mengganti ikon file `.exe` Windows.
