# Base image minimal untuk mengurangi attack surface dan ukuran image
FROM python:3.12-slim

# Cegah Python membuat file .pyc dan pastikan log langsung tampil di docker logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATABASE_PATH=/app/data/kos.db

# Direktori kerja di dalam container
WORKDIR /app

# Instal dependency lebih dulu agar Docker layer cache optimal
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Buat user & group non-root (prinsip least privilege)
RUN addgroup --system kosgroup && adduser --system --ingroup kosgroup --no-create-home kosuser

# Salin source code aplikasi (file sensitif sudah difilter lewat .dockerignore)
COPY app.py .
COPY templates/ ./templates/
COPY static/ ./static/

# Buat folder data untuk SQLite dan berikan izin tulis hanya ke user non-root
RUN mkdir -p /app/data && chown -R kosuser:kosgroup /app

# Jalankan container sebagai non-root user
USER kosuser

# Port aplikasi Flask/Gunicorn
EXPOSE 5000

# Pemeriksaan kesehatan container
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)" || exit 1

# Jalankan menggunakan Gunicorn (WSGI server), bukan Flask debug server
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]

