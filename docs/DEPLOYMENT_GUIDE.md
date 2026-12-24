# SafeScope AI v1.0 — Deployment & Operations Guide

> **Honest Scope Notice:** The included `docker-compose.yml` is tuned for **local development / controlled lab pilots** (bindings on `127.0.0.1`, HTTP without TLS). Follow the production hardening steps below before exposing SafeScope AI to users over the internet.

---

## 1. Local / Pilot Deployment (Docker Compose)

1. Copy `.env.example` to `.env` and set strong random values for:
   - `SECRET_KEY` (32+ random bytes)
   - `GITHUB_WEBHOOK_SECRET` (32+ random bytes)
   - `POSTGRES_PASSWORD`
   - `ZAP_API_KEY` (if running ZAP)
   - Keep `APP_ENV=production` on real servers so `validate_production_secrets()` refuses weak defaults.
   - Keep `ZAP_ALLOW_LOCAL_TESTING_TARGETS=false` and `ZAP_ALLOW_ACTIVE_SCAN=false` outside isolated staging/lab environments.
   - Set `GIT_AUTO_CLONE_ENABLED=true` only if you want webhook-triggered Semgrep scans to shallow-clone authorized remote repos into temporary subdirectories of `SEMGREP_ALLOWED_BASE_DIR`.
2. Validate configuration:
   ```bash
   docker compose config --quiet
   ```
3. Build and start core stack:
   ```bash
   docker compose up -d --build
   ```
   Optional isolated lab targets (Juice Shop, WebGoat, ZAP):
   ```bash
   docker compose --profile security up -d
   ```
4. Verify readiness:
   - `GET http://127.0.0.1:8000/api/v1/health` → must return `"status": "ok"`, `"database_ok": true`, `"redis_ok": true`.
   - `GET http://127.0.0.1:5173/` → React UI.
   - Celery check: `docker compose exec -T worker celery -A app.services.celery_app.celery_app inspect ping`.
5. **Schema Migrations:** `init_db()` runs idempotently on FastAPI startup, creates missing tables (including `organizations`), adds new v1.0 columns safely on SQLite/PostgreSQL, and backfills any `NULL` `organization_id` rows to `Default Organization` without deleting existing data.

---

## 2. Production Server Checklist (Required Before Public Exposure)

1. **HTTPS / TLS Termination:** Place Caddy, Traefik, or Nginx + Let's Encrypt in front of `frontend` (`:80`) and `backend` (`:8000`) with HSTS and HTTP→HTTPS redirect. Do NOT expose `:8000`, `:5432`, `:6379`, or `:8080` directly to the internet.
2. **Firewall:** Allow only ports `80/tcp` and `443/tcp` inbound; restrict SSH to key-auth / VPN. Egress-firewall ZAP workers so they cannot reach RFC1918/cloud metadata (`169.254.169.254`) even via DNS rebinding.
3. **Secrets Management:** Inject secrets via server environment / Docker secrets / Vault; never commit `.env`. Rotate `SECRET_KEY` and `GITHUB_WEBHOOK_SECRET` periodically.
4. **PostgreSQL Backups & Recovery:**
   ```bash
   docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" | gzip > backup_$(date +%Y%m%d).sql.gz
   ```
   Schedule daily off-host encrypted backups and test restore quarterly:
   ```bash
   gunzip -c backup_YYYYMMDD.sql.gz | docker compose exec -T postgres psql -U "$POSTGRES_USER" "$POSTGRES_DB"
   ```
5. **Logging & Monitoring:** Ship container stdout JSON logs (`docker compose logs`) to Loki/ELK/CloudWatch; alert on `/api/v1/health` returning `"degraded"`, repeated `401`/`429` spikes, or Celery queue backlog.
6. **Resource Limits:** Configure CPU/memory limits in Compose (`mem_limit`, `cpus`) — Semgrep and ZAP can spike RAM on large repos/targets; size workers to ≥4 GB RAM for active scanning.
7. **Stale Job Recovery:** Startup automatically runs `recover_stale_jobs()`. Admins can also trigger `POST /api/v1/scans/recover-stale` if a worker container was forcefully terminated.
8. **GitHub Integration Setup:** Configure a GitHub repository webhook pointing to `https://<your-domain>/api/v1/webhooks/github` (`application/json`, `push` + `pull_request` events, exact `GITHUB_WEBHOOK_SECRET`). Keep repo authorization least-privilege.
