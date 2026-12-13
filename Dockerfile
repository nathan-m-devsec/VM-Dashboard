# Exposure Dashboard -- one container serving both halves:
#   /      threat intel (FastAPI)
#   /vm/   vuln management (Flask, mounted inside the same process)
#
# Build and run with docker compose (see docker-compose.yml and docs/DEPLOY.md).
#
# Python 3.14 to match what the app is developed and tested on.
FROM python:3.14-slim

# Debian security fixes released since the base image was published. Image
# scanners report CVEs in the base image's OS packages; most have no fix yet,
# but this picks up the ones that do on every build.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Optional: a TLS-inspection root CA. A network that re-signs outbound HTTPS
# with its own CA breaks every external feed's certificate check without it.
# Drop the CA (PEM, *.crt) into certs/ before building -- see certs/README.md.
# An empty certs/ builds fine, for a network that does not inspect TLS.
COPY certs/ /usr/local/share/ca-certificates/org/
RUN update-ca-certificates

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    # Both HTTP stacks read the system store, which now includes the CA above:
    # httpx via truststore, requests via this bundle.
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    # No OS keychain in a container. Secrets come from SECRET__* environment
    # variables (vm/secrets_store.py); this stops keyring probing for one.
    PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring \
    # Live data lives on volumes, never in the image (docker-compose.yml).
    EW_DB_PATH=/data/exposurewall.db \
    EW_DATA_DIR=/data \
    EW_VM_CACHE_DIR=/vm-cache

WORKDIR /app

# The lock, not requirements.txt: exact versions, each download checked against
# its hash.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY app/ app/
COPY vm/ vm/
COPY config/ config/
COPY seed/ seed/

# A non-root user, owning the two data folders so the named volumes mounted
# over them start out writable.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin dashboard \
    && mkdir -p /data /vm-cache \
    && chown -R dashboard:dashboard /data /vm-cache
USER dashboard

EXPOSE 8020

# /healthz answers without touching any vendor API.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8020/healthz', timeout=4)"

# ONE worker, always. The database is SQLite (one writer) and the refresh jobs
# run as threads inside this process, holding their progress in it; a second
# worker would run a second scheduler and race the first for the database.
# --no-access-log: the access log records query strings, which name hosts and
# addresses.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8020", "--workers", "1", "--no-access-log"]
