FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCOPESCAN_MODE=saas \
    SCOPESCAN_DB_PATH=/data/scopescan.db \
    SCOPESCAN_TRUST_CF_PROXY=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends dnsutils \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "gunicorn>=23,<24"

RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 scopescan \
    && mkdir -p /app /data \
    && chown -R scopescan:scopescan /app /data

WORKDIR /app
COPY --chown=scopescan:scopescan scopescan ./scopescan
COPY --chown=scopescan:scopescan assets ./assets
COPY --chown=scopescan:scopescan server.py index.html ./

USER scopescan
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["gunicorn", "--workers", "4", "--threads", "4", "--timeout", "30", "--graceful-timeout", "15", "--bind", "0.0.0.0:8080", "--access-logfile", "-", "--error-logfile", "-", "server:application"]
