# Changelog

Semua perubahan penting pada koleksi plugin **OJS 3.4.x Custom Plugins** dicatat di file ini.

---

## `securitySpamScanner`

### [1.0.9] - 2026-12-17
- **Fitur:** Menambahkan **Alert Keamanan di Dashboard Admin OJS** (khusus Site Administrator) beserta indikator `(!)` pada menu sidebar `Security Scanner` jika terdeteksi file berbahaya di `files_dir` atau akun `suspect` spam/bot.
- **Performa:** Ringkasan alert disimpan dalam cache (`alertCache`, TTL 15 menit) dan otomatis diperbarui/dibersihkan saat halaman scanner dibuka atau aksi pembersihan dijalankan.

### [1.0.8] - 2026-12-15
- **Fitur:** Menambahkan tombol 1-klik **Disable Semua Suspect (Auto Batch)** dengan progress bar real-time dan tombol **Hentikan** (memproses 50 akun per batch via AJAX agar aman dari timeout server).

### [1.0.7] - 2026-12-15
- **Fitur:** Menambahkan pagination (`50 / 100 / 200 / 300` akun per halaman) lengkap dengan tombol navigasi halaman dan mempertahankan filter, pencarian, serta halaman aktif setelah aksi bulk/satuan.
- **UI:** Kartu KPI *Indikasi Kuat Akun Bot/Spam* kini menampilkan `300+` jika masih ada lebih dari 300 akun berpola bot di database.

### [1.0.6] - 2026-12-15
- **Perbaikan:** `scanSpamUsers()` kini memindai per batch hingga 300 akun `suspect` ditemukan, sehingga akun spam/bot lama tidak terlewat oleh batas `limit(300)` sebelum filter heuristik.
- **Perbaikan:** Mengganti `$_SESSION['sss_flash']` dengan API session native OJS (`getSessionVar` / `setSessionVar` / `unsetSessionVar`).
- **Perbaikan:** Menambahkan flag `RecursiveIteratorIterator::CATCH_GET_CHILD` pada `scanFilesDir()` agar folder tanpa izin baca di `files_dir` tidak memicu error 500.
- **Keamanan & UI:** Mengganti inline `onclick`/`onsubmit` dengan atribut `data-confirm` dan event listener JS terpisah.
- **UI:** Menambahkan footer kredit pengembang, versi plugin, tautan repositori, dan lisensi GPL-3.0 di dashboard scanner.

### [1.0.5] - 2026-12-15
- Rilis publik awal untuk OJS 3.4.x (`<sitewide>1</sitewide>`, menu sidebar otomatis khusus Site Administrator).
- Dashboard KPI keamanan & distribusi tingkat keparahan (`Kritis`, `Tinggi`, `Sedang`).
- Deteksi & pembersihan akun spam/bot (heuristik `Given Name = Username`, afiliasi $\le 3$ huruf, pola username, domain email berisiko, dan status submit/review).
- Pemindaian `files_dir` untuk skrip berbahaya dengan validasi `realpath`, serta audit Site Admin, Journal Manager, dan plugin non-standar.

---

## `requirePhone`

### [1.0.1] - 2026-12-15
- **Perbaikan:** Menambahkan pengecekan null-safety untuk `$session` pada `RequirePhonePlugin::injectPrompt()` sebelum memanggil `getCSRFToken()`.

### [1.0.0] - 2026-11-05
- Rilis awal plugin wajib isi nomor telepon/WhatsApp dengan modal pemblokir untuk pengguna yang sudah login.
- Mendukung normalisasi format nomor telepon internasional (default kode negara `62`) serta lokalisasi bahasa Indonesia (`id`) dan Inggris (`en`).
