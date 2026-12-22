"""
AndikaKost — Aplikasi Web Manajemen Kos dengan Security Hardening.
Dibangun untuk Tugas Personal: Secure Containerized Application.
"""

from functools import wraps
import hmac
import logging
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timezone

from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Konfigurasi Logging (tampil di stdout / docker logs)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("sistem_kos")

# ---------------------------------------------------------------------------
# Muat .env lokal jika tersedia (env var OS / Docker --env-file tetap prioritas)
# ---------------------------------------------------------------------------
def _load_dotenv_if_present():
    env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.isfile(env_file):
        return
    try:
        with open(env_file, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key:
                    os.environ.setdefault(key, value)
    except OSError:
        logger.warning("Gagal membaca file .env lokal; menggunakan environment variable sistem.")


_load_dotenv_if_present()

# ---------------------------------------------------------------------------
# Inisialisasi Flask & Validasi Secret dari Environment Variable
# ---------------------------------------------------------------------------
app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
if not SECRET_KEY or len(SECRET_KEY) < 16:
    raise RuntimeError(
        "SECRET_KEY wajib diatur melalui environment variable (minimal 16 karakter). "
        "Contoh: salin .env.example menjadi .env lalu jalankan dengan --env-file .env."
    )

app.config["SECRET_KEY"] = SECRET_KEY
app.config["DATABASE_PATH"] = os.environ.get(
    "DATABASE_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "kos.db")
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # Batasi ukuran request (1 MB)

VALID_TIPE_KAMAR = {"Standard", "Deluxe", "VIP"}
VALID_STATUS_KAMAR = {"Kosong", "Terisi"}
VALID_STATUS_PENGHUNI = {"Aktif", "Keluar"}
VALID_STATUS_PEMBAYARAN = {"Lunas", "Belum Lunas"}


# ---------------------------------------------------------------------------
# Helper Database SQLite
# ---------------------------------------------------------------------------
def get_db():
    """Membuka koneksi SQLite per request dengan foreign key aktif."""
    if "db" not in g:
        db_dir = os.path.dirname(os.path.abspath(app.config["DATABASE_PATH"]))
        os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(app.config["DATABASE_PATH"], timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Membuat skema tabel dan melakukan seeding awal tanpa password hard-code."""
    db_path = app.config["DATABASE_PATH"]
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")

    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('ADMIN', 'USER')),
                full_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kamar (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nomor_kamar TEXT NOT NULL UNIQUE,
                tipe TEXT NOT NULL CHECK(tipe IN ('Standard', 'Deluxe', 'VIP')),
                harga_bulanan INTEGER NOT NULL CHECK(harga_bulanan > 0),
                fasilitas TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL CHECK(status IN ('Kosong', 'Terisi')) DEFAULT 'Kosong'
            );

            CREATE TABLE IF NOT EXISTS penghuni (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama TEXT NOT NULL,
                no_hp TEXT NOT NULL,
                kamar_id INTEGER,
                tanggal_masuk TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('Aktif', 'Keluar')) DEFAULT 'Aktif',
                FOREIGN KEY (kamar_id) REFERENCES kamar(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS pembayaran (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                penghuni_id INTEGER NOT NULL,
                periode TEXT NOT NULL,
                jumlah INTEGER NOT NULL CHECK(jumlah > 0),
                tanggal_bayar TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('Lunas', 'Belum Lunas')) DEFAULT 'Belum Lunas',
                catatan TEXT NOT NULL DEFAULT '',
                FOREIGN KEY (penghuni_id) REFERENCES penghuni(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                path TEXT NOT NULL,
                detail TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pemesanan (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                kamar_id INTEGER NOT NULL,
                nama_pemesan TEXT NOT NULL,
                no_hp TEXT NOT NULL,
                tanggal_masuk TEXT NOT NULL,
                durasi_bulan INTEGER NOT NULL CHECK(durasi_bulan >= 1 AND durasi_bulan <= 24),
                catatan TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL CHECK(status IN ('Menunggu', 'Disetujui', 'Ditolak', 'Dibatalkan')) DEFAULT 'Menunggu',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (kamar_id) REFERENCES kamar(id) ON DELETE CASCADE
            );
            """
        )

        # Kunci transaksi secara atomik agar aman saat beberapa worker Gunicorn start bersamaan
        conn.execute("BEGIN IMMEDIATE;")

        # Seed akun awal hanya dari environment variable (zero hard-coded password)
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            admin_username = os.environ.get("ADMIN_USERNAME", "admin").strip()
            admin_password = os.environ.get("ADMIN_PASSWORD", "")
            user_username = os.environ.get("USER_USERNAME", "penghuni").strip()
            user_password = os.environ.get("USER_PASSWORD", "")

            if len(admin_password) < 6 or len(user_password) < 6:
                raise RuntimeError(
                    "ADMIN_PASSWORD dan USER_PASSWORD wajib diatur melalui environment variable "
                    "(minimal 6 karakter) untuk inisialisasi akun awal."
                )
            if len(admin_password) < 8 or len(user_password) < 8:
                logger.warning(
                    "Password awal kurang dari 8 karakter; disarankan gunakan password lebih kuat di luar pengujian lokal."
                )
            if admin_username == user_username:
                raise RuntimeError("ADMIN_USERNAME dan USER_USERNAME tidak boleh sama.")

            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            conn.execute(
                """
                INSERT OR IGNORE INTO users (username, password_hash, role, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (admin_username, generate_password_hash(admin_password), "ADMIN", "Pengelola Kos", now),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO users (username, password_hash, role, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user_username, generate_password_hash(user_password), "USER", "Penghuni Kos", now),
            )
            logger.info("Akun awal ADMIN dan USER berhasil diinisialisasi dari environment variable.")

        # Seed data contoh kos jika tabel kamar masih kosong
        kamar_count = conn.execute("SELECT COUNT(*) FROM kamar").fetchone()[0]
        if kamar_count == 0:
            sample_kamar = [
                ("A-101", "Standard", 850000, "Kasur, Lemari, Meja Belajar, Wi-Fi", "Terisi"),
                ("A-102", "Standard", 850000, "Kasur, Lemari, Meja Belajar, Wi-Fi", "Kosong"),
                ("B-201", "Deluxe", 1250000, "AC, Kamar Mandi Dalam, Kasur, Wi-Fi", "Terisi"),
                ("B-202", "Deluxe", 1250000, "AC, Kamar Mandi Dalam, Kasur, Wi-Fi", "Kosong"),
                ("C-301", "VIP", 1750000, "AC, Water Heater, TV, Balkon, Wi-Fi", "Terisi"),
            ]
            conn.executemany(
                """
                INSERT OR IGNORE INTO kamar (nomor_kamar, tipe, harga_bulanan, fasilitas, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                sample_kamar,
            )

            kamar_rows = {
                row["nomor_kamar"]: row["id"]
                for row in conn.execute("SELECT id, nomor_kamar FROM kamar").fetchall()
            }

            sample_penghuni = [
                ("Budi Santoso", "081234567890", kamar_rows.get("A-101"), "2026-08-01", "Aktif"),
                ("Siti Rahmawati", "082198765432", kamar_rows.get("B-201"), "2026-09-10", "Aktif"),
                ("Dimas Pratama", "085611223344", kamar_rows.get("C-301"), "2026-10-05", "Aktif"),
            ]
            conn.executemany(
                """
                INSERT INTO penghuni (nama, no_hp, kamar_id, tanggal_masuk, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                sample_penghuni,
            )

            penghuni_rows = {
                row["nama"]: row["id"]
                for row in conn.execute("SELECT id, nama FROM penghuni").fetchall()
            }

            sample_pembayaran = [
                (penghuni_rows["Budi Santoso"], "2026-12", 850000, "2026-12-03", "Lunas", "Transfer bank"),
                (penghuni_rows["Siti Rahmawati"], "2026-12", 1250000, "2026-12-05", "Lunas", "Transfer bank"),
                (penghuni_rows["Dimas Pratama"], "2026-12", 1750000, "2026-12-22", "Belum Lunas", "Menunggu konfirmasi"),
                (penghuni_rows["Budi Santoso"], "2026-11", 850000, "2026-11-02", "Lunas", "Transfer bank"),
            ]
            conn.executemany(
                """
                INSERT INTO pembayaran (penghuni_id, periode, jumlah, tanggal_bayar, status, catatan)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                sample_pembayaran,
            )

        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Security Audit Logging, CSRF Protection, & Security Headers
# ---------------------------------------------------------------------------
def log_security_event(event_type, detail, username=None, role=None):
    """Mencatat aktivitas keamanan ke stdout dan tabel security_logs."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    actor_user = username or (g.user["username"] if getattr(g, "user", None) else "anonymous")
    actor_role = role or (g.user["role"] if getattr(g, "user", None) else "NONE")
    ip_addr = request.remote_addr or "unknown"
    req_path = request.path

    logger.info(
        "SECURITY_EVENT type=%s user=%s role=%s ip=%s path=%s detail=%s",
        event_type,
        actor_user,
        actor_role,
        ip_addr,
        req_path,
        detail,
    )

    try:
        db = get_db()
        db.execute(
            """
            INSERT INTO security_logs (timestamp, event_type, username, role, ip_address, path, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, event_type, actor_user, actor_role, ip_addr, req_path, detail),
        )
        db.commit()
    except sqlite3.Error as exc:
        logger.error("Gagal menulis security_logs: %s", exc)


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def verify_csrf():
    """Memvalidasi CSRF token untuk setiap request POST."""
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        log_security_event("CSRF_FAILED", "Token CSRF tidak valid atau tidak ditemukan.")
        return False
    return True


@app.before_request
def load_current_user():
    """Verifikasi ulang user dari database pada setiap request (Zero Trust verification)."""
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        db = get_db()
        row = db.execute(
            "SELECT id, username, role, full_name, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is not None:
            g.user = row
        else:
            session.clear()


@app.after_request
def apply_security_headers(response):
    """Menambahkan HTTP security headers dasar pada setiap respons."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if request.path != "/health" and not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.context_processor
def inject_template_globals():
    return {
        "current_user": getattr(g, "user", None),
        "csrf_token": get_csrf_token,
    }


@app.template_filter("rupiah")
def format_rupiah(value):
    try:
        return f"Rp {int(value):,}".replace(",", ".")
    except (TypeError, ValueError):
        return "Rp 0"


@app.template_filter("mask_phone")
def mask_phone(value):
    """Menyensor nomor HP sebagian untuk role USER (prinsip least privilege)."""
    text = str(value or "")
    if len(text) <= 6:
        return "****"
    return f"{text[:4]}{'*' * (len(text) - 7)}{text[-3:]}"


# ---------------------------------------------------------------------------
# Decorator Authentication & Authorization (RBAC)
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Silakan login terlebih dahulu untuk mengakses halaman ini.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                flash("Silakan login terlebih dahulu.", "warning")
                return redirect(url_for("login"))
            if g.user["role"] not in allowed_roles:
                log_security_event(
                    "ACCESS_DENIED",
                    f"Percobaan akses ditolak; role {g.user['role']} bukan {','.join(allowed_roles)}.",
                )
                return (
                    render_template(
                        "403.html",
                        required_roles=", ".join(allowed_roles),
                    ),
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def sync_kamar_status(db, kamar_id):
    """Menyesuaikan status kamar (Kosong/Terisi) berdasarkan penghuni aktif."""
    if not kamar_id:
        return
    aktif = db.execute(
        "SELECT COUNT(*) FROM penghuni WHERE kamar_id = ? AND status = 'Aktif'",
        (kamar_id,),
    ).fetchone()[0]
    new_status = "Terisi" if aktif > 0 else "Kosong"
    db.execute("UPDATE kamar SET status = ? WHERE id = ?", (new_status, kamar_id))


# ---------------------------------------------------------------------------
# Health Check (untuk Docker HEALTHCHECK)
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    try:
        db = get_db()
        db.execute("SELECT 1").fetchone()
        return jsonify({"status": "ok"}), 200
    except sqlite3.Error:
        return jsonify({"status": "error"}), 500


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        if not verify_csrf():
            flash("Permintaan tidak valid (CSRF token gagal).", "error")
            return render_template("login.html"), 403

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username dan password wajib diisi.", "error")
            return render_template("login.html"), 400

        db = get_db()
        user = db.execute(
            "SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            log_security_event(
                "LOGIN_FAILED",
                "Kredensial tidak valid.",
                username=username,
                role="NONE",
            )
            flash("Username atau password salah.", "error")
            return render_template("login.html"), 401

        # Regenerasi session untuk mencegah session fixation
        session.clear()
        session["user_id"] = user["id"]
        session["_csrf_token"] = secrets.token_hex(32)
        g.user = user
        log_security_event("LOGIN_SUCCESS", "Pengguna berhasil login.")
        flash(f"Selamat datang, {user['full_name']} ({user['role']}).", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not verify_csrf():
        flash("Permintaan logout tidak valid.", "error")
        return redirect(url_for("dashboard"))
    log_security_event("LOGOUT", "Pengguna keluar dari sistem.")
    session.clear()
    flash("Anda telah keluar dari sistem.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard & Read-Only Views (ADMIN & USER)
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "total_kamar": db.execute("SELECT COUNT(*) FROM kamar").fetchone()[0],
        "kamar_terisi": db.execute("SELECT COUNT(*) FROM kamar WHERE status = 'Terisi'").fetchone()[0],
        "kamar_kosong": db.execute("SELECT COUNT(*) FROM kamar WHERE status = 'Kosong'").fetchone()[0],
        "penghuni_aktif": db.execute("SELECT COUNT(*) FROM penghuni WHERE status = 'Aktif'").fetchone()[0],
        "total_lunas": db.execute(
            "SELECT COALESCE(SUM(jumlah), 0) FROM pembayaran WHERE status = 'Lunas'"
        ).fetchone()[0],
        "tagihan_pending": db.execute(
            "SELECT COUNT(*) FROM pembayaran WHERE status = 'Belum Lunas'"
        ).fetchone()[0],
        "pesanan_pending": db.execute(
            "SELECT COUNT(*) FROM pemesanan WHERE status = 'Menunggu'"
            + ("" if g.user["role"] == "ADMIN" else " AND user_id = ?"),
            () if g.user["role"] == "ADMIN" else (g.user["id"],),
        ).fetchone()[0],
        "pesanan_total_user": db.execute(
            "SELECT COUNT(*) FROM pemesanan WHERE user_id = ?",
            (g.user["id"],),
        ).fetchone()[0],
    }

    if g.user["role"] == "ADMIN":
        kamar_list = db.execute(
            "SELECT * FROM kamar ORDER BY nomor_kamar ASC LIMIT 6"
        ).fetchall()

        pembayaran_terbaru = db.execute(
            """
            SELECT p.*, pg.nama AS nama_penghuni, k.nomor_kamar
            FROM pembayaran p
            JOIN penghuni pg ON p.penghuni_id = pg.id
            LEFT JOIN kamar k ON pg.kamar_id = k.id
            ORDER BY p.id DESC
            LIMIT 5
            """
        ).fetchall()

        pesanan_terbaru = db.execute(
            """
            SELECT pm.*, k.nomor_kamar, k.tipe, k.harga_bulanan, u.username AS username_pemesan
            FROM pemesanan pm
            JOIN kamar k ON pm.kamar_id = k.id
            JOIN users u ON pm.user_id = u.id
            ORDER BY CASE pm.status WHEN 'Menunggu' THEN 0 ELSE 1 END ASC, pm.id DESC
            LIMIT 5
            """
        ).fetchall()

        recent_logs = db.execute(
            "SELECT timestamp, event_type, username, role, path FROM security_logs ORDER BY id DESC LIMIT 5"
        ).fetchall()

        return render_template(
            "dashboard.html",
            stats=stats,
            kamar_list=kamar_list,
            pembayaran_terbaru=pembayaran_terbaru,
            pesanan_terbaru=pesanan_terbaru,
            recent_logs=recent_logs,
        )

    kamar_kosong_cards = db.execute(
        "SELECT * FROM kamar WHERE status = 'Kosong' ORDER BY harga_bulanan ASC, nomor_kamar ASC"
    ).fetchall()

    pesanan_saya = db.execute(
        """
        SELECT pm.*, k.nomor_kamar, k.tipe, k.harga_bulanan
        FROM pemesanan pm
        JOIN kamar k ON pm.kamar_id = k.id
        WHERE pm.user_id = ?
        ORDER BY pm.id DESC
        LIMIT 5
        """,
        (g.user["id"],),
    ).fetchall()

    return render_template(
        "dashboard.html",
        stats=stats,
        kamar_kosong_cards=kamar_kosong_cards,
        pesanan_saya=pesanan_saya,
    )


@app.route("/kamar")
@login_required
def kamar_list():
    db = get_db()
    rows = db.execute("SELECT * FROM kamar ORDER BY nomor_kamar ASC").fetchall()
    return render_template("kamar.html", kamar_rows=rows)


@app.route("/penghuni")
@login_required
def penghuni_list():
    db = get_db()
    rows = db.execute(
        """
        SELECT pg.*, k.nomor_kamar, k.tipe
        FROM penghuni pg
        LEFT JOIN kamar k ON pg.kamar_id = k.id
        ORDER BY pg.status ASC, pg.nama ASC
        """
    ).fetchall()
    return render_template("penghuni.html", penghuni_rows=rows)


@app.route("/pembayaran")
@login_required
def pembayaran_list():
    db = get_db()
    rows = db.execute(
        """
        SELECT p.*, pg.nama AS nama_penghuni, k.nomor_kamar
        FROM pembayaran p
        JOIN penghuni pg ON p.penghuni_id = pg.id
        LEFT JOIN kamar k ON pg.kamar_id = k.id
        ORDER BY p.periode DESC, p.id DESC
        """
    ).fetchall()
    return render_template("pembayaran.html", pembayaran_rows=rows)


# ---------------------------------------------------------------------------
# Pemesanan Kamar (USER memesan & kelola pesanan sendiri; ADMIN verifikasi)
# ---------------------------------------------------------------------------
@app.route("/kamar/<int:kamar_id>/pesan", methods=["GET", "POST"])
@role_required("USER")
def kamar_pesan(kamar_id):
    db = get_db()
    kamar = db.execute("SELECT * FROM kamar WHERE id = ?", (kamar_id,)).fetchone()
    if kamar is None:
        flash("Data kamar tidak ditemukan.", "error")
        return redirect(url_for("kamar_list"))

    if kamar["status"] != "Kosong":
        flash(f"Kamar {kamar['nomor_kamar']} sedang terisi dan tidak dapat dipesan.", "warning")
        return redirect(url_for("kamar_list"))

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="USER"), 403

        nama_pemesan = request.form.get("nama_pemesan", "").strip()[:100]
        no_hp = request.form.get("no_hp", "").strip()[:25]
        tanggal_masuk = request.form.get("tanggal_masuk", "").strip()
        durasi_raw = request.form.get("durasi_bulan", "1").strip()
        catatan = request.form.get("catatan", "").strip()[:200]

        if not nama_pemesan or not no_hp or not tanggal_masuk:
            flash("Nama pemesan, nomor HP, dan tanggal masuk wajib diisi.", "error")
            return (
                render_template("pesan_kamar.html", kamar=kamar, form_data=request.form),
                400,
            )

        digits_only = "".join(ch for ch in no_hp if ch.isdigit())
        if len(digits_only) < 8:
            flash("Nomor HP tidak valid (minimal 8 digit angka).", "error")
            return (
                render_template("pesan_kamar.html", kamar=kamar, form_data=request.form),
                400,
            )

        try:
            datetime.strptime(tanggal_masuk, "%Y-%m-%d")
        except ValueError:
            flash("Format tanggal masuk tidak valid (gunakan YYYY-MM-DD).", "error")
            return (
                render_template("pesan_kamar.html", kamar=kamar, form_data=request.form),
                400,
            )

        try:
            durasi_bulan = int(durasi_raw)
            if durasi_bulan < 1 or durasi_bulan > 24:
                raise ValueError
        except ValueError:
            flash("Durasi sewa harus antara 1 hingga 24 bulan.", "error")
            return (
                render_template("pesan_kamar.html", kamar=kamar, form_data=request.form),
                400,
            )

        duplicate = db.execute(
            """
            SELECT id FROM pemesanan
            WHERE user_id = ? AND kamar_id = ? AND status = 'Menunggu'
            """,
            (g.user["id"], kamar_id),
        ).fetchone()
        if duplicate is not None:
            flash(
                f"Anda sudah memiliki pesanan yang sedang menunggu konfirmasi untuk kamar {kamar['nomor_kamar']}.",
                "warning",
            )
            return redirect(url_for("pesanan_list"))

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute(
            """
            INSERT INTO pemesanan (user_id, kamar_id, nama_pemesan, no_hp, tanggal_masuk, durasi_bulan, catatan, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Menunggu', ?)
            """,
            (g.user["id"], kamar_id, nama_pemesan, no_hp, tanggal_masuk, durasi_bulan, catatan, now),
        )
        db.commit()

        log_security_event(
            "BOOKING_CREATE",
            f"User memesan kamar {kamar['nomor_kamar']} ({durasi_bulan} bulan, masuk {tanggal_masuk}).",
        )
        flash(
            f"Pesanan kamar {kamar['nomor_kamar']} berhasil dikirim dan menunggu persetujuan admin.",
            "success",
        )
        return redirect(url_for("pesanan_list"))

    return render_template(
        "pesan_kamar.html",
        kamar=kamar,
        form_data={
            "nama_pemesan": g.user["full_name"],
            "durasi_bulan": 1,
            "tanggal_masuk": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        },
    )


@app.route("/pesanan")
@login_required
def pesanan_list():
    db = get_db()
    if g.user["role"] == "ADMIN":
        rows = db.execute(
            """
            SELECT pm.*, k.nomor_kamar, k.tipe, k.harga_bulanan, k.status AS status_kamar,
                   u.username AS username_pemesan
            FROM pemesanan pm
            JOIN kamar k ON pm.kamar_id = k.id
            JOIN users u ON pm.user_id = u.id
            ORDER BY
                CASE pm.status WHEN 'Menunggu' THEN 0 ELSE 1 END ASC,
                pm.id DESC
            """
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT pm.*, k.nomor_kamar, k.tipe, k.harga_bulanan, k.status AS status_kamar,
                   u.username AS username_pemesan
            FROM pemesanan pm
            JOIN kamar k ON pm.kamar_id = k.id
            JOIN users u ON pm.user_id = u.id
            WHERE pm.user_id = ?
            ORDER BY pm.id DESC
            """,
            (g.user["id"],),
        ).fetchall()

    kamar_kosong = db.execute(
        "SELECT id, nomor_kamar, tipe, harga_bulanan, fasilitas FROM kamar WHERE status = 'Kosong' ORDER BY nomor_kamar ASC"
    ).fetchall()

    return render_template(
        "pesanan.html",
        pesanan_rows=rows,
        kamar_kosong=kamar_kosong,
    )


@app.route("/pesanan/<int:pesanan_id>/batal", methods=["POST"])
@login_required
def pesanan_batal(pesanan_id):
    if not verify_csrf():
        return render_template("403.html", required_roles="Pemilik Pesanan"), 403

    db = get_db()
    pesanan = db.execute(
        """
        SELECT pm.*, k.nomor_kamar
        FROM pemesanan pm
        JOIN kamar k ON pm.kamar_id = k.id
        WHERE pm.id = ?
        """,
        (pesanan_id,),
    ).fetchone()
    if pesanan is None:
        flash("Data pesanan tidak ditemukan.", "error")
        return redirect(url_for("pesanan_list"))

    # Ownership check (mencegah IDOR: user tidak boleh membatalkan pesanan user lain)
    if pesanan["user_id"] != g.user["id"] and g.user["role"] != "ADMIN":
        log_security_event(
            "ACCESS_DENIED",
            f"Percobaan membatalkan pesanan ID {pesanan_id} milik user lain.",
        )
        return render_template("403.html", required_roles="Pemilik Pesanan"), 403

    if pesanan["status"] != "Menunggu":
        flash("Hanya pesanan berstatus 'Menunggu' yang dapat dibatalkan.", "warning")
        return redirect(url_for("pesanan_list"))

    db.execute("UPDATE pemesanan SET status = 'Dibatalkan' WHERE id = ?", (pesanan_id,))
    db.commit()
    log_security_event(
        "BOOKING_CANCEL",
        f"Membatalkan pesanan ID {pesanan_id} (kamar {pesanan['nomor_kamar']}).",
    )
    flash(f"Pesanan kamar {pesanan['nomor_kamar']} telah dibatalkan.", "info")
    return redirect(url_for("pesanan_list"))


@app.route("/admin/pesanan/<int:pesanan_id>/proses", methods=["POST"])
@role_required("ADMIN")
def pesanan_proses(pesanan_id):
    if not verify_csrf():
        return render_template("403.html", required_roles="ADMIN"), 403

    aksi = request.form.get("aksi", "").strip().lower()
    if aksi not in {"setujui", "tolak"}:
        flash("Aksi pemrosesan pesanan tidak valid.", "error")
        return redirect(url_for("pesanan_list"))

    db = get_db()
    pesanan = db.execute(
        """
        SELECT pm.*, k.nomor_kamar, k.harga_bulanan, k.status AS status_kamar
        FROM pemesanan pm
        JOIN kamar k ON pm.kamar_id = k.id
        WHERE pm.id = ?
        """,
        (pesanan_id,),
    ).fetchone()
    if pesanan is None:
        flash("Data pesanan tidak ditemukan.", "error")
        return redirect(url_for("pesanan_list"))

    if pesanan["status"] != "Menunggu":
        flash("Pesanan ini sudah diproses sebelumnya.", "warning")
        return redirect(url_for("pesanan_list"))

    if aksi == "tolak":
        db.execute("UPDATE pemesanan SET status = 'Ditolak' WHERE id = ?", (pesanan_id,))
        db.commit()
        log_security_event(
            "ADMIN_ACTION",
            f"Menolak pesanan ID {pesanan_id} (kamar {pesanan['nomor_kamar']}).",
        )
        flash(f"Pesanan kamar {pesanan['nomor_kamar']} ditolak.", "info")
        return redirect(url_for("pesanan_list"))

    # Aksi setujui: update bersyarat agar tahan race condition (mencegah double booking)
    lock_cur = db.execute(
        "UPDATE kamar SET status = 'Terisi' WHERE id = ? AND status = 'Kosong'",
        (pesanan["kamar_id"],),
    )
    if lock_cur.rowcount != 1:
        db.rollback()
        flash(f"Kamar {pesanan['nomor_kamar']} sudah terisi. Tolak pesanan atau pilih kamar lain.", "error")
        return redirect(url_for("pesanan_list"))

    cursor = db.execute(
        """
        INSERT INTO penghuni (nama, no_hp, kamar_id, tanggal_masuk, status)
        VALUES (?, ?, ?, ?, 'Aktif')
        """,
        (pesanan["nama_pemesan"], pesanan["no_hp"], pesanan["kamar_id"], pesanan["tanggal_masuk"]),
    )
    penghuni_id = cursor.lastrowid

    db.execute("UPDATE pemesanan SET status = 'Disetujui' WHERE id = ?", (pesanan_id,))

    # Otomatis tolak pesanan lain yang masih menunggu untuk kamar yang sama
    db.execute(
        """
        UPDATE pemesanan
        SET status = 'Ditolak'
        WHERE kamar_id = ? AND id != ? AND status = 'Menunggu'
        """,
        (pesanan["kamar_id"], pesanan_id),
    )

    # Buat tagihan sewa awal (status Belum Lunas)
    periode = pesanan["tanggal_masuk"][:7]
    total_sewa = int(pesanan["harga_bulanan"]) * int(pesanan["durasi_bulan"])
    db.execute(
        """
        INSERT INTO pembayaran (penghuni_id, periode, jumlah, tanggal_bayar, status, catatan)
        VALUES (?, ?, ?, ?, 'Belum Lunas', ?)
        """,
        (
            penghuni_id,
            periode,
            total_sewa,
            pesanan["tanggal_masuk"],
            f"Pesanan #{pesanan_id} ({pesanan['durasi_bulan']} bulan)",
        ),
    )
    db.commit()

    log_security_event(
        "ADMIN_ACTION",
        f"Menyetujui pesanan ID {pesanan_id} (kamar {pesanan['nomor_kamar']} untuk {pesanan['nama_pemesan']}).",
    )
    flash(
        f"Pesanan disetujui! {pesanan['nama_pemesan']} ditambahkan sebagai penghuni kamar {pesanan['nomor_kamar']} beserta tagihan awal.",
        "success",
    )
    return redirect(url_for("pesanan_list"))


# ---------------------------------------------------------------------------
# Admin Panel & Security Logs (KHUSUS ADMIN)
# ---------------------------------------------------------------------------
@app.route("/admin")
@role_required("ADMIN")
def admin_panel():
    db = get_db()
    users = db.execute(
        "SELECT id, username, role, full_name, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    logs = db.execute(
        "SELECT * FROM security_logs ORDER BY id DESC LIMIT 50"
    ).fetchall()
    return render_template("admin.html", users=users, logs=logs)


# ---------------------------------------------------------------------------
# CRUD Kamar (KHUSUS ADMIN)
# ---------------------------------------------------------------------------
@app.route("/admin/kamar/tambah", methods=["GET", "POST"])
@role_required("ADMIN")
def kamar_create():
    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        nomor_kamar = request.form.get("nomor_kamar", "").strip()[:20]
        tipe = request.form.get("tipe", "").strip()
        fasilitas = request.form.get("fasilitas", "").strip()[:200]
        status = request.form.get("status", "Kosong").strip()
        harga_raw = request.form.get("harga_bulanan", "").strip()

        if not nomor_kamar or tipe not in VALID_TIPE_KAMAR or status not in VALID_STATUS_KAMAR:
            flash("Data kamar tidak valid. Periksa kembali semua kolom.", "error")
            return render_template("kamar_form.html", mode="tambah", kamar=request.form), 400

        try:
            harga_bulanan = int(harga_raw)
            if harga_bulanan <= 0:
                raise ValueError
        except ValueError:
            flash("Harga bulanan harus berupa angka lebih dari 0.", "error")
            return render_template("kamar_form.html", mode="tambah", kamar=request.form), 400

        db = get_db()
        try:
            db.execute(
                """
                INSERT INTO kamar (nomor_kamar, tipe, harga_bulanan, fasilitas, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (nomor_kamar, tipe, harga_bulanan, fasilitas, status),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash(f"Nomor kamar '{nomor_kamar}' sudah terdaftar.", "error")
            return render_template("kamar_form.html", mode="tambah", kamar=request.form), 409

        log_security_event("ADMIN_ACTION", f"Menambah kamar {nomor_kamar}.")
        flash(f"Kamar {nomor_kamar} berhasil ditambahkan.", "success")
        return redirect(url_for("kamar_list"))

    return render_template("kamar_form.html", mode="tambah", kamar={})


@app.route("/admin/kamar/<int:kamar_id>/edit", methods=["GET", "POST"])
@role_required("ADMIN")
def kamar_edit(kamar_id):
    db = get_db()
    kamar = db.execute("SELECT * FROM kamar WHERE id = ?", (kamar_id,)).fetchone()
    if kamar is None:
        flash("Data kamar tidak ditemukan.", "error")
        return redirect(url_for("kamar_list"))

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        nomor_kamar = request.form.get("nomor_kamar", "").strip()[:20]
        tipe = request.form.get("tipe", "").strip()
        fasilitas = request.form.get("fasilitas", "").strip()[:200]
        status = request.form.get("status", "Kosong").strip()
        harga_raw = request.form.get("harga_bulanan", "").strip()

        if not nomor_kamar or tipe not in VALID_TIPE_KAMAR or status not in VALID_STATUS_KAMAR:
            flash("Data kamar tidak valid.", "error")
            return render_template("kamar_form.html", mode="edit", kamar=kamar), 400

        try:
            harga_bulanan = int(harga_raw)
            if harga_bulanan <= 0:
                raise ValueError
        except ValueError:
            flash("Harga bulanan harus berupa angka lebih dari 0.", "error")
            return render_template("kamar_form.html", mode="edit", kamar=kamar), 400

        try:
            db.execute(
                """
                UPDATE kamar
                SET nomor_kamar = ?, tipe = ?, harga_bulanan = ?, fasilitas = ?, status = ?
                WHERE id = ?
                """,
                (nomor_kamar, tipe, harga_bulanan, fasilitas, status, kamar_id),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash(f"Nomor kamar '{nomor_kamar}' sudah digunakan kamar lain.", "error")
            return render_template("kamar_form.html", mode="edit", kamar=kamar), 409

        log_security_event("ADMIN_ACTION", f"Mengubah kamar ID {kamar_id} ({nomor_kamar}).")
        flash(f"Kamar {nomor_kamar} berhasil diperbarui.", "success")
        return redirect(url_for("kamar_list"))

    return render_template("kamar_form.html", mode="edit", kamar=kamar)


@app.route("/admin/kamar/<int:kamar_id>/hapus", methods=["POST"])
@role_required("ADMIN")
def kamar_delete(kamar_id):
    if not verify_csrf():
        return render_template("403.html", required_roles="ADMIN"), 403

    db = get_db()
    kamar = db.execute("SELECT nomor_kamar FROM kamar WHERE id = ?", (kamar_id,)).fetchone()
    if kamar is None:
        flash("Data kamar tidak ditemukan.", "error")
        return redirect(url_for("kamar_list"))

    db.execute("DELETE FROM kamar WHERE id = ?", (kamar_id,))
    db.commit()
    log_security_event("ADMIN_ACTION", f"Menghapus kamar {kamar['nomor_kamar']}.")
    flash(f"Kamar {kamar['nomor_kamar']} berhasil dihapus.", "success")
    return redirect(url_for("kamar_list"))


# ---------------------------------------------------------------------------
# CRUD Penghuni (KHUSUS ADMIN)
# ---------------------------------------------------------------------------
@app.route("/admin/penghuni/tambah", methods=["GET", "POST"])
@role_required("ADMIN")
def penghuni_create():
    db = get_db()
    kamar_options = db.execute("SELECT * FROM kamar ORDER BY nomor_kamar ASC").fetchall()

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        nama = request.form.get("nama", "").strip()[:100]
        no_hp = request.form.get("no_hp", "").strip()[:25]
        kamar_id_raw = request.form.get("kamar_id", "").strip()
        tanggal_masuk = request.form.get("tanggal_masuk", "").strip()
        status = request.form.get("status", "Aktif").strip()

        if not nama or not no_hp or not tanggal_masuk or status not in VALID_STATUS_PENGHUNI:
            flash("Semua kolom wajib diisi dengan benar.", "error")
            return (
                render_template(
                    "penghuni_form.html",
                    mode="tambah",
                    penghuni=request.form,
                    kamar_options=kamar_options,
                ),
                400,
            )

        kamar_id = int(kamar_id_raw) if kamar_id_raw.isdigit() else None
        if kamar_id is not None:
            exists = db.execute("SELECT id FROM kamar WHERE id = ?", (kamar_id,)).fetchone()
            if exists is None:
                flash("Kamar yang dipilih tidak valid.", "error")
                return (
                    render_template(
                        "penghuni_form.html",
                        mode="tambah",
                        penghuni=request.form,
                        kamar_options=kamar_options,
                    ),
                    400,
                )

        db.execute(
            """
            INSERT INTO penghuni (nama, no_hp, kamar_id, tanggal_masuk, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (nama, no_hp, kamar_id, tanggal_masuk, status),
        )
        sync_kamar_status(db, kamar_id)
        db.commit()

        log_security_event("ADMIN_ACTION", f"Menambah penghuni {nama}.")
        flash(f"Penghuni {nama} berhasil ditambahkan.", "success")
        return redirect(url_for("penghuni_list"))

    return render_template(
        "penghuni_form.html",
        mode="tambah",
        penghuni={},
        kamar_options=kamar_options,
    )


@app.route("/admin/penghuni/<int:penghuni_id>/edit", methods=["GET", "POST"])
@role_required("ADMIN")
def penghuni_edit(penghuni_id):
    db = get_db()
    penghuni = db.execute("SELECT * FROM penghuni WHERE id = ?", (penghuni_id,)).fetchone()
    if penghuni is None:
        flash("Data penghuni tidak ditemukan.", "error")
        return redirect(url_for("penghuni_list"))

    kamar_options = db.execute("SELECT * FROM kamar ORDER BY nomor_kamar ASC").fetchall()

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        nama = request.form.get("nama", "").strip()[:100]
        no_hp = request.form.get("no_hp", "").strip()[:25]
        kamar_id_raw = request.form.get("kamar_id", "").strip()
        tanggal_masuk = request.form.get("tanggal_masuk", "").strip()
        status = request.form.get("status", "Aktif").strip()

        if not nama or not no_hp or not tanggal_masuk or status not in VALID_STATUS_PENGHUNI:
            flash("Data penghuni tidak valid.", "error")
            return (
                render_template(
                    "penghuni_form.html",
                    mode="edit",
                    penghuni=penghuni,
                    kamar_options=kamar_options,
                ),
                400,
            )

        old_kamar_id = penghuni["kamar_id"]
        new_kamar_id = int(kamar_id_raw) if kamar_id_raw.isdigit() else None
        if new_kamar_id is not None:
            exists = db.execute("SELECT id FROM kamar WHERE id = ?", (new_kamar_id,)).fetchone()
            if exists is None:
                flash("Kamar yang dipilih tidak valid.", "error")
                return (
                    render_template(
                        "penghuni_form.html",
                        mode="edit",
                        penghuni=penghuni,
                        kamar_options=kamar_options,
                    ),
                    400,
                )

        db.execute(
            """
            UPDATE penghuni
            SET nama = ?, no_hp = ?, kamar_id = ?, tanggal_masuk = ?, status = ?
            WHERE id = ?
            """,
            (nama, no_hp, new_kamar_id, tanggal_masuk, status, penghuni_id),
        )
        sync_kamar_status(db, old_kamar_id)
        if new_kamar_id != old_kamar_id:
            sync_kamar_status(db, new_kamar_id)
        db.commit()

        log_security_event("ADMIN_ACTION", f"Mengubah penghuni ID {penghuni_id} ({nama}).")
        flash(f"Data penghuni {nama} berhasil diperbarui.", "success")
        return redirect(url_for("penghuni_list"))

    return render_template(
        "penghuni_form.html",
        mode="edit",
        penghuni=penghuni,
        kamar_options=kamar_options,
    )


@app.route("/admin/penghuni/<int:penghuni_id>/hapus", methods=["POST"])
@role_required("ADMIN")
def penghuni_delete(penghuni_id):
    if not verify_csrf():
        return render_template("403.html", required_roles="ADMIN"), 403

    db = get_db()
    penghuni = db.execute("SELECT nama, kamar_id FROM penghuni WHERE id = ?", (penghuni_id,)).fetchone()
    if penghuni is None:
        flash("Data penghuni tidak ditemukan.", "error")
        return redirect(url_for("penghuni_list"))

    db.execute("DELETE FROM penghuni WHERE id = ?", (penghuni_id,))
    sync_kamar_status(db, penghuni["kamar_id"])
    db.commit()
    log_security_event("ADMIN_ACTION", f"Menghapus penghuni {penghuni['nama']}.")
    flash(f"Penghuni {penghuni['nama']} berhasil dihapus.", "success")
    return redirect(url_for("penghuni_list"))


# ---------------------------------------------------------------------------
# CRUD Pembayaran (KHUSUS ADMIN)
# ---------------------------------------------------------------------------
@app.route("/admin/pembayaran/tambah", methods=["GET", "POST"])
@role_required("ADMIN")
def pembayaran_create():
    db = get_db()
    penghuni_options = db.execute(
        """
        SELECT pg.id, pg.nama, k.nomor_kamar, k.harga_bulanan
        FROM penghuni pg
        LEFT JOIN kamar k ON pg.kamar_id = k.id
        ORDER BY pg.nama ASC
        """
    ).fetchall()

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        penghuni_id_raw = request.form.get("penghuni_id", "").strip()
        periode = request.form.get("periode", "").strip()[:20]
        jumlah_raw = request.form.get("jumlah", "").strip()
        tanggal_bayar = request.form.get("tanggal_bayar", "").strip()
        status = request.form.get("status", "Belum Lunas").strip()
        catatan = request.form.get("catatan", "").strip()[:200]

        if not penghuni_id_raw.isdigit() or not periode or not tanggal_bayar or status not in VALID_STATUS_PEMBAYARAN:
            flash("Data pembayaran tidak valid.", "error")
            return (
                render_template(
                    "pembayaran_form.html",
                    mode="tambah",
                    pembayaran=request.form,
                    penghuni_options=penghuni_options,
                ),
                400,
            )

        penghuni_id = int(penghuni_id_raw)
        exists = db.execute("SELECT nama FROM penghuni WHERE id = ?", (penghuni_id,)).fetchone()
        if exists is None:
            flash("Penghuni tidak ditemukan.", "error")
            return (
                render_template(
                    "pembayaran_form.html",
                    mode="tambah",
                    pembayaran=request.form,
                    penghuni_options=penghuni_options,
                ),
                400,
            )

        try:
            jumlah = int(jumlah_raw)
            if jumlah <= 0:
                raise ValueError
        except ValueError:
            flash("Jumlah pembayaran harus berupa angka lebih dari 0.", "error")
            return (
                render_template(
                    "pembayaran_form.html",
                    mode="tambah",
                    pembayaran=request.form,
                    penghuni_options=penghuni_options,
                ),
                400,
            )

        db.execute(
            """
            INSERT INTO pembayaran (penghuni_id, periode, jumlah, tanggal_bayar, status, catatan)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (penghuni_id, periode, jumlah, tanggal_bayar, status, catatan),
        )
        db.commit()

        log_security_event(
            "ADMIN_ACTION",
            f"Menambah pembayaran untuk {exists['nama']} periode {periode} ({status}).",
        )
        flash("Data pembayaran berhasil ditambahkan.", "success")
        return redirect(url_for("pembayaran_list"))

    return render_template(
        "pembayaran_form.html",
        mode="tambah",
        pembayaran={},
        penghuni_options=penghuni_options,
    )


@app.route("/admin/pembayaran/<int:pembayaran_id>/edit", methods=["GET", "POST"])
@role_required("ADMIN")
def pembayaran_edit(pembayaran_id):
    db = get_db()
    pembayaran = db.execute("SELECT * FROM pembayaran WHERE id = ?", (pembayaran_id,)).fetchone()
    if pembayaran is None:
        flash("Data pembayaran tidak ditemukan.", "error")
        return redirect(url_for("pembayaran_list"))

    penghuni_options = db.execute(
        """
        SELECT pg.id, pg.nama, k.nomor_kamar, k.harga_bulanan
        FROM penghuni pg
        LEFT JOIN kamar k ON pg.kamar_id = k.id
        ORDER BY pg.nama ASC
        """
    ).fetchall()

    if request.method == "POST":
        if not verify_csrf():
            return render_template("403.html", required_roles="ADMIN"), 403

        penghuni_id_raw = request.form.get("penghuni_id", "").strip()
        periode = request.form.get("periode", "").strip()[:20]
        jumlah_raw = request.form.get("jumlah", "").strip()
        tanggal_bayar = request.form.get("tanggal_bayar", "").strip()
        status = request.form.get("status", "Belum Lunas").strip()
        catatan = request.form.get("catatan", "").strip()[:200]

        if not penghuni_id_raw.isdigit() or not periode or not tanggal_bayar or status not in VALID_STATUS_PEMBAYARAN:
            flash("Data pembayaran tidak valid.", "error")
            return (
                render_template(
                    "pembayaran_form.html",
                    mode="edit",
                    pembayaran=pembayaran,
                    penghuni_options=penghuni_options,
                ),
                400,
            )

        penghuni_id = int(penghuni_id_raw)
        if db.execute("SELECT id FROM penghuni WHERE id = ?", (penghuni_id,)).fetchone() is None:
            flash("Penghuni tidak ditemukan.", "error")
            return redirect(url_for("pembayaran_list"))

        try:
            jumlah = int(jumlah_raw)
            if jumlah <= 0:
                raise ValueError
        except ValueError:
            flash("Jumlah pembayaran harus berupa angka lebih dari 0.", "error")
            return (
                render_template(
                    "pembayaran_form.html",
                    mode="edit",
                    pembayaran=pembayaran,
                    penghuni_options=penghuni_options,
                ),
                400,
            )

        db.execute(
            """
            UPDATE pembayaran
            SET penghuni_id = ?, periode = ?, jumlah = ?, tanggal_bayar = ?, status = ?, catatan = ?
            WHERE id = ?
            """,
            (penghuni_id, periode, jumlah, tanggal_bayar, status, catatan, pembayaran_id),
        )
        db.commit()

        log_security_event("ADMIN_ACTION", f"Mengubah pembayaran ID {pembayaran_id} ({status}).")
        flash("Data pembayaran berhasil diperbarui.", "success")
        return redirect(url_for("pembayaran_list"))

    return render_template(
        "pembayaran_form.html",
        mode="edit",
        pembayaran=pembayaran,
        penghuni_options=penghuni_options,
    )


@app.route("/admin/pembayaran/<int:pembayaran_id>/hapus", methods=["POST"])
@role_required("ADMIN")
def pembayaran_delete(pembayaran_id):
    if not verify_csrf():
        return render_template("403.html", required_roles="ADMIN"), 403

    db = get_db()
    row = db.execute("SELECT id, periode FROM pembayaran WHERE id = ?", (pembayaran_id,)).fetchone()
    if row is None:
        flash("Data pembayaran tidak ditemukan.", "error")
        return redirect(url_for("pembayaran_list"))

    db.execute("DELETE FROM pembayaran WHERE id = ?", (pembayaran_id,))
    db.commit()
    log_security_event("ADMIN_ACTION", f"Menghapus pembayaran ID {pembayaran_id} (periode {row['periode']}).")
    flash("Data pembayaran berhasil dihapus.", "success")
    return redirect(url_for("pembayaran_list"))


# ---------------------------------------------------------------------------
# Inisialisasi Database Saat Aplikasi Dimuat
# ---------------------------------------------------------------------------
init_db()


if __name__ == "__main__":
    # Hanya untuk pengujian lokal non-container; di Docker dijalankan oleh Gunicorn.
    app.run(host="127.0.0.1", port=5000, debug=False)
