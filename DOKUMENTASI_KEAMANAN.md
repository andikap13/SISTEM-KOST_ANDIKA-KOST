# Dokumentasi Keamanan — AndikaKost (Sistem Manajemen Kos)

Dokumen ini disiapkan sebagai bahan **BAB 4 (Security Assessment)**, **BAB 5 (Security Hardening)**, **Zero Trust Mini Analysis**, dan **Pertanyaan Analisis** untuk laporan PDF tugas *Secure Containerized Application*.

---

## 1. Security Assessment (Temuan Awal Sebelum Hardening)

| No. | Temuan | Risiko |
|---|---|---|
| 1 | Tidak ada mekanisme authentication (login) | Siapa pun dapat mengakses data kamar, penghuni, dan pembayaran tanpa identitas yang terverifikasi. |
| 2 | Tidak ada pembagian role (semua pengguna memiliki akses penuh) | *Excessive privilege*: pengguna biasa dapat menambah, mengubah, atau menghapus data penting kos. |
| 3 | Password dan `SECRET_KEY` ditulis langsung di source code | *Credential leakage*: rahasia ikut bocor ketika kode diunggah ke GitHub atau dibagikan. |
| 4 | Container berjalan menggunakan user `root` dan server debug Flask | *Privilege escalation* dan eksposur informasi error internal jika aplikasi tereksploitasi. |
| 5 | File database SQLite, `.env`, dan cache berpotensi tersalin ke image | *Unauthorized access* & kebocoran data sensitif melalui Docker image. |
| 6 | Tidak ada proteksi CSRF, input validation ketat, atau HTTP security headers | Rentan terhadap pemalsuan request (CSRF), manipulasi input, *clickjacking*, dan *MIME sniffing*. |
| 7 | Tidak ada pencatatan aktivitas keamanan (*audit log*) | Percobaan login gagal atau akses ilegal sulit dideteksi dan diinvestigasi. |

---

## 2. Security Audit Matrix

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | Akun Pengguna | Credential theft & brute force | Tidak ada autentikasi / password tersimpan plaintext | High | Form login + *password hashing* Werkzeug (`generate_password_hash` / `check_password_hash`), minimal 8 karakter, pesan error generik, regenerasi session saat login | Fixed |
| 2 | Data Kamar, Penghuni, & Pembayaran | Unauthorized modification / deletion | Tidak ada authorization (semua user bisa CRUD) | High | RBAC 2 role (`ADMIN`: CRUD, `USER`: Read-Only) yang diverifikasi di sisi server via decorator `@role_required("ADMIN")`; pelanggaran dikembalikan HTTP `403 ACCESS DENIED` | Fixed |
| 3 | Privasi Kontak Penghuni | Exposure of personal data | Semua role melihat nomor HP lengkap | Medium | Prinsip *least privilege*: nomor HP disensor sebagian (`mask_phone`) pada tampilan role `USER` | Fixed |
| 4 | Source Code & Config | Secret leakage | `SECRET_KEY` / password di-*hard-code* di kode atau `Dockerfile` | High | Seluruh secret wajib dimuat dari *environment variable* (`--env-file .env`), aplikasi *fail-fast* jika `SECRET_KEY` tidak diset, `.env` diblokir di `.gitignore` & `.dockerignore` | Fixed |
| 5 | Docker Container | Privilege escalation & large attack surface | Container berjalan sebagai `root` dengan base image penuh & dev server | Medium | Base image minimal `python:3.12-slim`, user non-root `kosuser`, server WSGI `gunicorn`, `HEALTHCHECK`, `no-new-privileges`, `cap_drop: ALL` (di Compose) | Fixed |
| 6 | Database SQLite | SQL Injection & unauthorized file inclusion | Query dinamis string & file `.db` ikut ter-build ke image | High | Semua query SQL menggunakan *parameterized query* (`?`), `PRAGMA foreign_keys = ON`, file `.db`/`data/` dikecualikan di `.dockerignore` & disimpan di Docker volume | Fixed |
| 7 | Sesi & Endpoint Form | CSRF, XSS, Clickjacking | Tidak ada token CSRF & HTTP security headers | Medium | CSRF token per sesi (`secrets.token_hex` + `hmac.compare_digest`), Jinja2 auto-escaping, cookie `HttpOnly` & `SameSite=Lax`, CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` | Fixed |
| 8 | Sistem Operasional & Audit | Unmonitored intrusion attempts | Tidak ada pencatatan event keamanan | Medium | Tabel `security_logs` + output `stdout` (`docker logs`) mencatat `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `ACCESS_DENIED`, `CSRF_FAILED`, dan `ADMIN_ACTION` | Fixed |

---

## 3. Zero Trust Mini Analysis

Prinsip Zero Trust (*"Never Trust, Always Verify"*) diterapkan pada aplikasi AndikaKost melalui alur berikut:

```text
User
  ↓
Authentication (Login + Password Hash Werkzeug + Regenerasi Session)
  ↓
Continuous Verification (before_request mengecek ulang user & role dari DB)
  ↓
Authorization / RBAC (ADMIN vs USER, dicek di backend tiap route)
  ↓
Least Privilege (USER hanya Read + No. HP disensor; Container non-root)
  ↓
Application (Flask + Gunicorn + Parameterized SQL + CSRF + Security Headers)
  ↓
Database (SQLite di Docker volume terpisah, di luar image)
  ↓
Monitoring & Logging (security_logs DB + stdout docker logs)
```

1. **Authentication:** Setiap pengguna wajib membuktikan identitasnya melalui `/login`; tidak ada halaman data yang terbuka tanpa sesi valid.
2. **Authorization:** Hak akses ditentukan secara eksplisit berdasarkan role (`ADMIN` atau `USER`). Route `/admin/*` menolak akses role `USER` dengan HTTP `403`.
3. **Least Privilege:**
   - Pada level aplikasi, role `USER` hanya dapat membaca data dan tidak melihat nomor HP lengkap penghuni.
   - Pada level container, proses aplikasi berjalan sebagai user non-root `kosuser`, bukan `root`.
4. **Verification:** Pada setiap request, hook `@app.before_request` memuat ulang data pengguna dan role langsung dari database sehingga jika akun dihapus atau role berubah, sesi lama langsung tidak berlaku. Setiap request `POST` juga diverifikasi token CSRF-nya.
5. **Monitoring / Logging:** Seluruh aktivitas penting (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `ACCESS_DENIED`, `CSRF_FAILED`, `ADMIN_ACTION`, `LOGOUT`) dicatat ke tabel `security_logs` serta `stdout` container agar bisa dipantau melalui panel `/admin` dan perintah `docker logs`.

---

## 4. Jawaban Pertanyaan Analisis (Bagian O)

1. **Perbedaan authentication dan authorization pada aplikasi:**
   - *Authentication* memverifikasi **siapa** pengguna (proses login username & password yang dicocokkan dengan hash di tabel `users`).
   - *Authorization* memverifikasi **apa yang boleh dilakukan** pengguna setelah login (pengecekan role `ADMIN` vs `USER` lewat decorator `@role_required("ADMIN")`).

2. **Mengapa aplikasi membutuhkan RBAC?**
   Karena pengelola kos (`ADMIN`) dan penghuni/pengamat (`USER`) memiliki kebutuhan akses yang berbeda. RBAC memisahkan hak akses secara terstruktur, mudah diaudit, dan mencegah pengguna biasa memodifikasi data pembayaran atau kamar.

3. **Risiko jika seluruh user diberikan hak akses administrator:**
   Terjadi *excessive privilege*. Satu akun biasa yang bocor atau disalahgunakan bisa menghapus data penghuni, memanipulasi status pembayaran menjadi `Lunas`, atau melihat seluruh *security audit log*.

4. **Risiko jika password database / secret ditulis langsung di source code:**
   Terjadi *credential leakage*. Siapa pun yang membaca repository GitHub, salinan file, atau Docker image dapat langsung mengambil kredensial/secret tersebut (termasuk memalsukan session cookie jika `SECRET_KEY` bocor).

5. **Risiko menjalankan container menggunakan user `root`:**
   Jika penyerang berhasil mengeksploitasi celah di aplikasi, mereka langsung mendapatkan hak tertinggi di dalam container (*privilege escalation*), dapat memodifikasi file aplikasi, dan memperbesar dampak apabila terjadi *container escape* ke host.

6. **Aset paling penting pada aplikasi:**
   - Kredensial akun (`users`, `password_hash`) dan `SECRET_KEY`.
   - Data pembayaran sewa (integritas keuangan kos).
   - Data pribadi penghuni (nama, nomor HP, kamar).
   - Data kamar & ketersediaan serta *security audit log*.

7. **Minimal tiga threat yang mungkin menyerang aplikasi:**
   - *Credential theft / brute force* terhadap akun `ADMIN`.
   - *Unauthorized access / privilege escalation* (role `USER` mencoba membuka endpoint `/admin/*`).
   - *Secret leakage* (kredensial terbawa ke repository atau Docker image).
   - *SQL Injection* atau *Cross-Site Request Forgery (CSRF)* pada form input.

8. **Minimal tiga vulnerability yang ditemukan:**
   - Tidak adanya login/autentikasi pada versi aplikasi tanpa hardening.
   - Tidak adanya RBAC di sisi backend.
   - Risiko *hard-coded* password/`SECRET_KEY` di kode atau `Dockerfile`.
   - Eksekusi container sebagai user `root` dan terikutnya file `.env`/`.db` ke image.

9. **Bagaimana security control mengurangi risiko tersebut:**
   - *Password hashing* + validasi panjang password + session `HttpOnly` melindungi akun dari pencurian kredensial plaintext.
   - `@role_required("ADMIN")` dan *data masking* mencegah akses maupun modifikasi tanpa izin.
   - *Environment variable* + `.dockerignore` + `.gitignore` menutup kebocoran secret.
   - Non-root user (`kosuser`), `python:3.12-slim`, dan `gunicorn` meminimalkan dampak eksploitasi pada container.
   - *Parameterized query* dan CSRF token mencegah SQL Injection serta pemalsuan request.

10. **Bagaimana prinsip Zero Trust diterapkan pada aplikasi:**
    Setiap request diverifikasi ulang identitas dan role-nya di database, hak akses dibatasi seminimal mungkin (*least privilege* untuk user dan container), tidak ada rahasia tertanam di kode/image, dan setiap percobaan login gagal maupun akses ilegal langsung dicatat pada *audit log*.

