# Panduan Pengambilan Screenshot — Laporan AndikaKost

Panduan ini memetakan **14 screenshot wajib** dari *Bagian L* dokumen instruksi tugas (di PDF asli tertulis nomor `1` dan `20–32` akibat *bug* penomoran otomatis, sehingga jumlah sebenarnya adalah **14 screenshot**) agar rapi, lengkap, dan langsung siap ditempel ke **Laporan PDF BAB 1–7** (maks. 10–15 halaman).

---

## Persiapan Sebelum Screenshot

1. **Tutup tab `.env` di VS Code** agar `SECRET_KEY` tidak ikut tertangkap kamera!
2. Simpan semua screenshot di folder `screenshots/` (sudah dikecualikan di `.dockerignore`, jadi tidak akan memperbesar Docker image).
3. Gunakan **`Win + Shift + S`** (Snipping Tool Windows) agar hasil potongan fokus & terbaca jelas.
4. Pastikan **Docker Desktop** berstatus **Running** dan container `sistem-kos-app` aktif di `http://localhost:5000`.
5. Jika perintah `docker` belum terbaca di PowerShell baru, gunakan path penuh:
   ```powershell
   & "C:\Users\andik\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe"
   ```

---

## Daftar 14 Screenshot Wajib

| No. | Nomor di PDF | Nama File Saran | Bab Laporan | Cara Mengambil / Perintah | Yang Harus Terlihat Jelas |
|---|---|---|---|---|---|
| **1** | 1 | `01_source_code.png` | BAB 2 | Buka VS Code: tampilkan sidebar struktur folder proyek + `app.py` | Struktur `app.py`, `requirements.txt`, `Dockerfile`, `.dockerignore`, `templates/`, `static/` |
| **2** | 20 | `02_dockerfile.png` | BAB 3 | Buka `Dockerfile` dan `.dockerignore` (bisa split editor di VS Code) | `FROM python:3.12-slim`, `WORKDIR`, `COPY`, `RUN adduser`, `USER kosuser`, `EXPOSE 5000`, `HEALTHCHECK`, `CMD gunicorn` |
| **3** | 21 | `03_docker_build.png` | BAB 3 | Jalankan di PowerShell: `docker build -t sistem-kos .` | Proses build tiap layer (`[1/9]` s.d. `[9/9]`) dan pesan selesai (`naming to docker.io/library/sistem-kos:latest done`) |
| **4** | 22 | `04_docker_images.png` | BAB 3 | Jalankan `docker images sistem-kos` (atau tab **Images** di Docker Desktop) | Nama image `sistem-kos:latest`, Image ID, dan ukuran image yang ramping |
| **5** | 23 | `05_docker_ps.png` | BAB 3 | Jalankan `docker ps` (atau tab **Containers** di Docker Desktop) | Container `sistem-kos-app`, status `Up ... (healthy)`, dan mapping port `0.0.0.0:5000->5000/tcp` |
| **6** | 24 | `06_dashboard_browser.png` | BAB 2 / BAB 3 | Login sebagai `admin` / `admin123`, buka `http://localhost:5000` | URL `localhost:5000` terlihat, hero banner **AndikaKost**, 4 kartu KPI, tabel *Status Kamar*, *Pesanan*, *Pembayaran*, dan *Aktivitas Keamanan* |
| **7** | 25 | `07_halaman_login.png` | BAB 5 | Logout lalu buka `http://localhost:5000/login` | Tampilan *split-card* **AndikaKost** (panel visual `AK` + form login + chip keamanan) |
| **8** | 26 | `08_login_berhasil.png` | BAB 6 | Login dengan `admin` / `admin123` | Pesan flash hijau *"Selamat datang, Pengelola Kos (ADMIN)."* + dashboard tampil + badge role `ADMIN` di navbar |
| **9** | 27 | `09_login_gagal.png` | BAB 6 | Di `/login`, masukkan `admin` + password salah (mis. `salah123`) | Pesan error merah *"Username atau password salah."* (tidak membocorkan apakah username/password yang salah) |
| **10** | 28 | `10_rbac_user_vs_admin.png` | BAB 5 / BAB 6 | Login sebagai `user` / `user123`, buka Dashboard & `/penghuni` (atau sandingkan dengan tampilan `ADMIN`) | Menu `Admin & Log` **tidak ada**, tombol Edit/Hapus **tidak ada**, nomor HP penghuni **disensor** (`0812*****890`), dan tombol **`Pesan Kamar`** tersedia untuk kamar kosong |
| **11** | 29 | `11_akses_ditolak_403.png` | BAB 6 | Saat login sebagai `user`, ketik URL `http://localhost:5000/admin` di browser | Halaman merah **`403 ACCESS DENIED`** dengan keterangan role `USER` ditolak & tercatat di *Security Audit Log* |
| **12** | 30 | `12_security_container.png` | BAB 5 | Jalankan di PowerShell:<br>`docker exec sistem-kos-app id`<br>`docker exec sistem-kos-app ls -la /app` | Output `uid=100(kosuser) gid=101(kosgroup)` (**non-root**) serta daftar `/app` **tanpa** file `.env`, `.venv`, `.pdf`, atau `.md` |
| **13** | 31 | `13_security_audit_matrix.png` | BAB 4 | Buka tabel **Security Audit Matrix** di `DOKUMENTASI_KEAMANAN.md` (tekan `Ctrl+Shift+V` di VS Code untuk *Markdown Preview*) atau tabel di Word/PDF | Tabel minimal 5 baris berisi `No.`, `Asset`, `Threat`, `Vulnerability`, `Risk`, `Security Control`, `Status` |
| **14** | 32 | `14_hasil_security_testing.png` | BAB 6 | Login sebagai `admin`, buka `http://localhost:5000/admin` | Tabel **Security Audit Log** menampilkan event nyata hasil pengujian: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `ACCESS_DENIED`, `BOOKING_CREATE`, dll. |

---

## Screenshot Bonus (Direkomendasikan untuk Target Nilai 90–100)

| Nama File Saran | Bab Laporan | Perintah / Halaman | Nilai Tambah |
|---|---|---|---|
| `bonus_01_test_secret.png` | BAB 6 | PowerShell:<br>`Select-String -Path app.py,Dockerfile -Pattern "password\s*=\s*['""]|SECRET_KEY\s*=\s*['""]|admin123"` | Bukti langsung **Test 4** (output kosong = tidak ada secret *hard-code*) |
| `bonus_02_booking_user.png` | BAB 2 | Login `user` → klik **`Pesan Kamar`** di kamar kosong → isi form & lihat di `/pesanan` | Menunjukkan fitur unggulan pemesanan kamar yang sudah berfungsi |
| `bonus_03_docker_logs.png` | BAB 6 | PowerShell: `docker logs --tail 25 sistem-kos-app` | Bukti *monitoring/logging* (Gunicorn + `SECURITY_EVENT` di stdout container) |
| `bonus_04_docker_desktop.png` | BAB 3 | Jendela **Docker Desktop → Containers → `sistem-kos-app`** | Bukti visual container benar-benar terhubung & `Healthy` di Docker Desktop |

---

## Rekomendasi Penempatan di Laporan PDF (10–15 Halaman)

- **BAB 1 — Pendahuluan** (1 hal): tanpa screenshot (latar belakang, tujuan, deskripsi AndikaKost).
- **BAB 2 — Perancangan Aplikasi** (2 hal): `01_source_code.png`, `06_dashboard_browser.png`, *(opsional)* `bonus_02_booking_user.png`.
- **BAB 3 — Containerization** (2 hal): `02_dockerfile.png`, `03_docker_build.png`, `04_docker_images.png`, `05_docker_ps.png`, *(opsional)* `bonus_04_docker_desktop.png`.
- **BAB 4 — Security Assessment** (1–2 hal): `13_security_audit_matrix.png` (tabel langsung dari `DOKUMENTASI_KEAMANAN.md`).
- **BAB 5 — Security Hardening** (2 hal): `07_halaman_login.png`, `10_rbac_user_vs_admin.png`, `12_security_container.png`.
- **BAB 6 — Pengujian Keamanan** (2–3 hal): `08_login_berhasil.png`, `09_login_gagal.png`, `11_akses_ditolak_403.png`, `14_hasil_security_testing.png`, *(opsional)* `bonus_01_test_secret.png` & `bonus_03_docker_logs.png`.
- **BAB 7 — Kesimpulan & Lampiran** (1–2 hal): kesimpulan, keterbatasan, pengembangan lanjutan, serta jawaban *Zero Trust Mini Analysis* & 10 Pertanyaan Analisis (lihat `DOKUMENTASI_KEAMANAN.md`).

> **Tips Ukuran Halaman:** Taruh 2 gambar berukuran sedang per halaman secara berdampingan (atau atas–bawah) agar laporan tetap padat dan **tidak melebihi 15 halaman**.

---

## Template Caption Gambar (Siap Salin)

- *Gambar 1. Struktur source code aplikasi AndikaKost pada VS Code.*
- *Gambar 2. Konfigurasi Dockerfile (non-root user, Gunicorn, healthcheck) dan file .dockerignore.*
- *Gambar 3. Proses pembangunan Docker Image `sistem-kos:latest`.*
- *Gambar 4. Hasil daftar Docker Image (`docker images sistem-kos`).*
- *Gambar 5. Status Docker Container `sistem-kos-app` berjalan pada port 5000 (`docker ps`).*
- *Gambar 6. Halaman Dashboard Administrator AndikaKost pada browser (`http://localhost:5000`).*
- *Gambar 7. Halaman Login AndikaKost dengan proteksi autentikasi dan CSRF token.*
- *Gambar 8. Pengujian Test 1 — Login berhasil menggunakan kredensial valid.*
- *Gambar 9. Pengujian Test 2 — Login gagal menggunakan password salah (ditolak).*
- *Gambar 10. Implementasi Authorization/RBAC dan Least Privilege pada tampilan role `USER`.*
- *Gambar 11. Pengujian Test 3 — Akses ditolak (`403 ACCESS DENIED`) saat role `USER` membuka `/admin`.*
- *Gambar 12. Pengujian Test 5 — Bukti container berjalan sebagai user non-root `kosuser` dan bebas file `.env`.*
- *Gambar 13. Security Audit Matrix aplikasi AndikaKost.*
- *Gambar 14. Bukti hasil security testing pada halaman Security Audit Log (`/admin`).*

---

## Catatan Penting Sebelum Mengumpulkan

- Pada laporan, sebutkan bahwa penggunaan password sederhana (`admin123` / `user123`) hanya untuk **keperluan demo/pengujian lokal**, dan pada lingkungan *production* wajib diganti password kuat (≥ 8–12 karakter acak) melalui environment variable.
- Sebelum mengunggah ke GitHub, pastikan file `.env` dan `data/kos.db` tidak ikut ter-commit (`git status`).
