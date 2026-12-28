# P4 network forensics isolated runner (owner: D / P4)
# Build from the repository root:
#   docker build -f deploy/p4-net/Dockerfile -t qrguard-p4 .
FROM python:3.13-slim

# Create an unprivileged user (uid 10001); never run scans as root.
RUN useradd --create-home --uid 10001 scanner

WORKDIR /app

# Install only what P4 standalone entry needs (decode -> parse -> static + net).
# score.py / report.py / page.py / forensic.py are owned by teammates and not required here.
RUN pip install --no-cache-dir \
    pyyaml==6.0.5 \
    zxing-cpp==3.2.2 \
    pillow==13.0.0

COPY qrguard /app/qrguard
COPY deploy/p4-net/p4_entry.py /app/p4_entry.py

# Double lock inside the image:
#   QRGUARD_ISOLATED_ENV=1      declare isolated boundary
#   QRGUARD_REQUIRE_CONTAINER=1 verify container markers (/.dockerenv etc.) before any direct IP connect
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    QRGUARD_ISOLATED_ENV=1 \
    QRGUARD_REQUIRE_CONTAINER=1

USER 10001

# Pass a URL string or a QR image path inside the container (e.g. /samples/a.png).
ENTRYPOINT ["python", "/app/p4_entry.py"]
