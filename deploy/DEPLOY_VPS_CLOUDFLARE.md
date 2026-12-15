# Deploying ScopeScan Engine on a Linux VPS + Cloudflare

This guide deploys **ScopeScan Engine v2.0** in production with Gunicorn, SQLite WAL persistence, Caddy automatic HTTPS, and Cloudflare edge protection.

## 1. Prerequisites
- A Linux VPS (Ubuntu 24.04 / Debian 12 / Fedora, 1 vCPU & 1 GB RAM is plenty to start) with Docker & Docker Compose v2.
- A domain managed in **Cloudflare DNS**.

## 2. Configure Cloudflare DNS & SSL
1. In **Cloudflare DNS**, add an `A` record:
   - Name: `scopescan` (or `@`)
   - IPv4: `<YOUR_VPS_IP>`
   - Proxy status: **Proxied (orange cloud)**
2. In **Cloudflare SSL/TLS -> Overview**, set encryption mode to **Full (strict)**.
3. In **Cloudflare SSL/TLS -> Edge Certificates**, enable **Always Use HTTPS**, **Minimum TLS Version = 1.2**, and **TLS 1.3**.
4. *(Recommended)* In **Cloudflare Security -> WAF -> Rate limiting rules**, add a rule protecting `/api/*` (e.g., 30 requests / 1 minute per IP).

## 3. Firewall Your VPS
Allow SSH (`22`), HTTP (`80`), and HTTPS (`443`) — ideally restricting `80/443` exclusively to [Cloudflare IPv4/IPv6 ranges](https://www.cloudflare.com/ips/) so attackers cannot bypass Cloudflare WAF.

```bash
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

## 4. Deploy with Docker Compose
```bash
git clone git@github.com:m4rba4s/scope-scan.git
cd scope-scan
cp .env.example .env
# Edit .env and set SCOPESCAN_DOMAIN and SCOPESCAN_PUBLIC_BASE_URL
nano .env

docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml logs -f scopescan
```

## 5. Verify Production Health
```bash
curl -s https://scopescan.yourdomain.com/api/health | jq .
curl -sI https://scopescan.yourdomain.com/ | grep -iE 'strict-transport|x-frame|cross-origin'
```

## 6. Automated CISA KEV Feed Sync & SQLite Backups
Keep the CVE/KEV intelligence catalog fresh daily from the official CISA KEV JSON feed via cron:
```bash
# Run manually once or add to root/deploy crontab (`0 4 * * *`):
docker exec scopescan-engine python3 server.py --sync-cves
```

SQLite runs in WAL mode inside the `scopescan_data` volume. Back it up safely via the online backup API:
```bash
docker exec scopescan-engine python3 -c \
  "import sqlite3; src=sqlite3.connect('/data/scopescan.db'); dst=sqlite3.connect('/tmp/backup.db'); src.backup(dst); dst.close(); src.close()"
docker cp scopescan-engine:/tmp/backup.db ./scopescan-backup-$(date +%F).db
```
