# AndikaKost — Sistem Manajemen Kos (Secure Containerized Application)

Aplikasi web manajemen kos sederhana berbasis **Python/Flask + SQLite** yang dikemas ke dalam **Docker Container** dengan penerapan *security hardening* dasar (Authentication, RBAC, Least Privilege, Secret Management, Non-Root Container, CSRF, Security Headers, dan Audit Logging).

---

## Fitur Utama

- **Dashboard Ringkasan (`/`)**: statistik total kamar, kamar terisi/kosong, penghuni aktif, total pembayaran lunas, dan tagihan belum lunas.
- **Manajemen Kamar (`/kamar`)**: daftar kamar, tipe (`Standard`/`Deluxe`/`VIP`), harga sewa bulanan, fasilitas, dan status (`Kosong`/`Terisi`).
- **Manajemen Penghuni (`/penghuni`)**: data penghuni kos, relasi ke kamar (status kamar sinkron otomatis), dan penyensoran nomor HP untuk role `USER` (*least privilege*).
- **Manajemen Pembayaran (`/pembayaran`)**: pencatatan transaksi sewa per periode, status `Lunas`/`Belum Lunas`, dan catatan.
- **Panel Admin & Security Audit Log (`/admin`)**: khusus role `ADMIN` untuk melihat daftar akun terdaftar dan 50 aktivitas keamanan terbaru (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `ACCESS_DENIED`, `CSRF_FAILED`, `ADMIN_ACTION`, `LOGOUT`).
- **Health Check (`/health`)**: endpoint pemeriksaan status container untuk Docker `HEALTHCHECK`.

---

## Struktur Proyek

```text
Projekcloudandika/
├── app.py                   # Aplikasi utama Flask + Security Hardening
├── requirements.txt         # Dependency Python (versi terkunci)
├── Dockerfile               # Hardened Dockerfile (python:3.12-slim, non-root, gunicorn)
├── .dockerignore            # Mencegah secret, database, dan dokumen masuk ke image
├── .gitignore               # Mencegah .env dan database masuk ke repository Git
├── .env.example             # Contoh environment variable (tanpa kredensial asli)
├── docker-compose.yml       # Opsi menjalankan container dengan hardening tambahan
├── static/
│   └── style.css            # Stylesheet lokal (tanpa CDN eksternal agar CSP ketat)
├── templates/               # Template HTML Jinja2 (auto-escaping aktif)
├── README.md                # Panduan instalasi, Docker, dan pengujian
└── DOKUMENTASI_KEAMANAN.md  # Security Assessment, Audit Matrix, Zero Trust, Analisis
```

---

## Konfigurasi Secret (Wajib Sebelum Menjalankan)

Aplikasi **tidak memiliki password atau `SECRET_KEY` yang di-*hard-code***. Buat file `.env` dari `.env.example`:

**PowerShell (Windows):**
```powershell
Copy-Item .env.example .env
```

Isi file `.env` dengan nilai rahasia milik Anda sendiri:
- `SECRET_KEY`: minimal 16 karakter acak (disarankan 64 karakter hex).
- `ADMIN_PASSWORD`: minimal 8 karakter.
- `USER_PASSWORD`: minimal 8 karakter.

Untuk membuat `SECRET_KEY` acak:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

> **Penting:** Jangan commit file `.env` ke GitHub dan jangan menyalinnya ke dalam Docker image (`.env` sudah diblokir di `.gitignore` dan `.dockerignore`).

---

## Menjalankan dengan Docker

### 1. Build Docker Image
```powershell
docker build -t sistem-kos .
```

### 2. Cek Image
```powershell
docker images sistem-kos
```

### 3. Jalankan Container
```powershell
docker run -d `
  --name sistem-kos-app `
  -p 5000:5000 `
  --env-file .env `
  -v kos_data:/app/data `
  --security-opt no-new-privileges:true `
  sistem-kos
```

### 4. Cek Container Berjalan
```powershell
docker ps
docker logs sistem-kos-app
```

### 5. Akses Aplikasi
Buka browser ke:
```text
http://localhost:5000
```

### Alternatif: Menggunakan Docker Compose
```powershell
docker compose up -d --build
```
Untuk menghentikan:
```powershell
docker compose down
```

---

## Panduan Pengujian Keamanan (Sesuai Instruksi Tugas)

| Test | Skenario | Cara Uji | Hasil yang Diharapkan |
|---|---|---|---|
| **Test 1** | Login berhasil | Masukkan `ADMIN_USERNAME` + `ADMIN_PASSWORD` (atau akun `USER`) di `/login` | Redirect ke Dashboard & tercatat `LOGIN_SUCCESS` |
| **Test 2** | Password salah | Masukkan username benar + password salah di `/login` | Ditolak (HTTP 401), pesan generik *"Username atau password salah."*, tercatat `LOGIN_FAILED` |
| **Test 3** | `USER` akses `/admin` | Login sebagai `USER`, buka `http://localhost:5000/admin` | Halaman **403 ACCESS DENIED**, tercatat `ACCESS_DENIED` |
| **Test 4** | Tidak ada secret *hard-code* | Jalankan pencarian password/secret di source code & Dockerfile | Tidak ada password/secret asli di `app.py`, `Dockerfile`, maupun `templates/` |
| **Test 5** | Container non-root | Jalankan `docker exec sistem-kos-app id` | Output menunjukkan `uid=... (kosuser)`, bukan `root (uid=0)` |

Perintah cepat untuk **Test 4** (PowerShell):
```powershell
Select-String -Path app.py,Dockerfile -Pattern "password\s*=\s*['""]|SECRET_KEY\s*=\s*['""]"
```

Perintah cepat untuk **Test 5**:
```powershell
docker exec sistem-kos-app id
docker exec sistem-kos-app whoami
```

---

## Daftar Screenshot Wajib untuk Laporan

1. Source code aplikasi (`app.py` / struktur folder VS Code)
2. `Dockerfile`
3. Proses `docker build -t sistem-kos .`
4. Hasil `docker images`
5. Hasil `docker ps`
6. Aplikasi berjalan melalui browser (Dashboard)
7. Halaman login (`/login`)
8. Login berhasil
9. Login gagal (HTTP 401 / pesan ditolak)
10. Authorization / RBAC (perbedaan tampilan `ADMIN` vs `USER`)
11. Akses ditolak (`USER` membuka `/admin` → `403 ACCESS DENIED`)
12. Konfigurasi security container (`docker exec sistem-kos-app id` & `.dockerignore`)
13. Security Audit Matrix (lihat [DOKUMENTASI_KEAMANAN.md](DOKUMENTASI_KEAMANAN.md))
14. Hasil security testing (Audit Log di `/admin` + output `docker logs`)

