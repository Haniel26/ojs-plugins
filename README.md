# OJS 3.4.x Custom Plugins

[![GitHub Release](https://img.shields.io/github/v/release/Haniel26/ojs-plugins?label=Release)](https://github.com/Haniel26/ojs-plugins/releases)
[![GitHub Downloads](https://img.shields.io/github/downloads/Haniel26/ojs-plugins/total?label=Total%20Downloads)](https://github.com/Haniel26/ojs-plugins/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

Koleksi plugin kustom gratis (*open-source*) untuk **Open Journal Systems (OJS) 3.4.x**, dikembangkan oleh tim pengelola jurnal **STIE Pelita Nusantara Semarang**.

## Kompatibilitas & Persyaratan
- **OJS:** Dirancang dan diuji pada **OJS 3.4.x** (teruji di OJS `3.4.0.7`). Belum dijamin kompatibel dengan OJS `3.3.x` atau versi lebih lama karena perbedaan struktur namespace plugin PKP.
- **PHP:** PHP 8.1+ (sesuai standar OJS 3.4).
- **Hak Akses:** Fitur `securitySpamScanner` hanya dapat diakses oleh akun **Site Administrator** (`role_id = 1`).

## Daftar Plugin

### 1. `requirePhone` (v1.0.1)
Memaksa pengguna yang sudah login untuk melengkapi nomor HP/WhatsApp (`phone`) melalui modal sebelum melanjutkan aktivitas di OJS.
- Mendukung normalisasi format nomor telepon internasional (default kode negara `62`).
- Mendukung bahasa Indonesia (`id`) dan Inggris (`en`).

### 2. `securitySpamScanner` (v1.0.9)
Dashboard khusus **Site Administrator** (`/securityscanner`, tampil otomatis di sidebar kiri backend OJS) untuk:
1. **Infografis Ringkasan & Keparahan:** 4 kartu KPI (*Skor Kesehatan Keamanan*, *Akun Bot/Spam*, *File Berbahaya `files_dir`*, *Plugin Non-Standar/Admin*) serta bar distribusi tingkat keparahan (`Kritis`, `Tinggi`, `Sedang`).
2. **Scan Akun Spam/Bot:** Mendeteksi akun tanpa riwayat naskah/review/role admin dengan indikator pola username, domain email berisiko, `Given Name = Username`, dan afiliasi tidak wajar ($\le 3$ huruf), lengkap dengan kolom profil & status submit/review. Mendukung aksi **Disable** maupun **Hapus Permanen**.
3. **Scan `files_dir`:** Memindai `files_dir` untuk file skrip berbahaya (`.php`, `.phtml`, `.phar`, `.sh`, `.cgi`, `.pl`, `.py`, `.htaccess`) dan menghapusnya dengan validasi batas direktori.
4. **Audit Admin & Plugin:** Menampilkan daftar Site Admin / Journal Manager serta memeriksa folder `plugins/generic/` untuk menandai plugin non-standar.

#### Tampilan (`securitySpamScanner`)

![Scan Akun Spam/Bot](docs/images/scanner-spam-tab.png)

![Scan File Berbahaya di files_dir](docs/images/scanner-files-tab.png)

## Cara Pemasangan

> **Catatan:** Pastikan Anda masuk (login) sebagai **Site Administrator** saat memasang dan menggunakan `securitySpamScanner`.

### Opsi A: Via Dashboard OJS (Disarankan)
1. Masuk ke OJS sebagai **Site Administrator**.
2. Unduh arsip `.tar.gz` dari [halaman Releases](https://github.com/Haniel26/ojs-plugins/releases) (atau buat arsip dengan `tar -czf <namaPlugin>.tar.gz <namaPlugin>`).
3. Buka **Settings -> Website -> Plugins -> Upload A New Plugin**, lalu unggah file `.tar.gz`.
4. Aktifkan plugin pada daftar **Generic Plugins**.
5. Setelah aktif, refresh halaman — menu **Security Scanner** akan otomatis tampil di **sidebar kiri** dashboard OJS (khusus Site Administrator).

### Opsi B: Via CLI Server
1. Salin folder plugin ke `<OJS_ROOT>/plugins/generic/<namaPlugin>/`.
2. Jalankan:
   ```bash
   php lib/pkp/tools/installPluginVersion.php plugins/generic/<namaPlugin>/version.xml
   ```
3. Masuk ke OJS sebagai **Site Administrator**, aktifkan plugin melalui **Settings -> Website -> Plugins**, lalu refresh halaman hingga menu **Security Scanner** tampil di **sidebar kiri**.

## Catatan Keamanan (`securitySpamScanner`)
- **Proteksi Penghapusan Akun:** Akun Anda sendiri, akun dengan role **Site Admin / Journal Manager**, serta akun yang memiliki riwayat naskah, review, keputusan editor, atau catatan editorial **dilindungi** dan tidak dapat dihapus atau dinonaktifkan.
- **Proteksi Penghapusan File:** Hanya file dengan ekstensi skrip berbahaya di dalam `files_dir` yang dapat dihapus (dilengkapi validasi `realpath` agar tidak keluar dari batas direktori `files_dir`).
- **Keamanan Akses:** Seluruh aksi dilindungi pengecekan `Validation::isSiteAdmin()` dan token CSRF OJS, serta tidak menjalankan perintah OS/shell.

## Changelog
Riwayat lengkap perubahan versi untuk `securitySpamScanner` dan `requirePhone` tersedia di [CHANGELOG.md](CHANGELOG.md).

## Lisensi & Kredit
Didistribusikan di bawah lisensi **GNU General Public License v3.0 (GPL-3.0)**, selaras dengan lisensi Open Journal Systems (PKP).

Dikembangkan oleh tim pengelola jurnal **STIE Pelita Nusantara Semarang** &middot; [GitHub Repository](https://github.com/Haniel26/ojs-plugins) &middot; [Releases](https://github.com/Haniel26/ojs-plugins/releases)
