# ScopeScan Reproducible Before / After Nginx Lab

A loopback-only (`127.0.0.1`) Docker Compose lab comparing an intentionally misconfigured Nginx edge (`:8081`) against its hardened counterpart (`:8082`) side by side.

## Safety
- Both containers bind **exclusively to `127.0.0.1`**, run with `read_only: true` and `no-new-privileges:true`, and contain **only synthetic placeholder text** in `lab/app/.env`.

## Quick Demo
```bash
# 1. Start both containers
docker compose -f lab/docker-compose.yml up -d

# 2. Verify BEFORE (vulnerable off-by-slash + missing headers on :8081)
curl -sI http://127.0.0.1:8081/
curl -s --path-as-is http://127.0.0.1:8081/static../.env

# 3. Verify AFTER (hardened config on :8082)
curl -sI http://127.0.0.1:8082/
curl -sI --path-as-is http://127.0.0.1:8082/static../.env   # HTTP 404 Not Found

# 4. Run ScopeScan on localhost with SARIF output
.venv/bin/scope-scan 127.0.0.1 --team blue --profile quick --transport direct --scope scope.txt --sarif --yes

# 5. Tear down lab
docker compose -f lab/docker-compose.yml down
```
