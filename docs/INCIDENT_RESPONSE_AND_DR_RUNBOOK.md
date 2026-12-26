# SafeScope AI v2.0 — Incident Response, Retention & Disaster Recovery Runbook

## 1. Anomaly & Security Event Monitoring
Monitor structured JSON logs (`LOG_FORMAT=json`) and correlate every event using `X-Request-ID`:

- **Authentication abuse:** Spike in HTTP `401` / `429`, `failed_login_attempts`, `locked_until` activations, or MFA failures.
- **Webhook spoofing:** Repeated `webhook_rejected_signature`, `webhook_rejected_repo_mismatch`, `webhook_rejected_owner_mismatch`, or `webhook_rejected_cross_org` audit actions.
- **Dispatch / queue failures:** `webhook_dispatch_failed` audit logs, Celery `Celery task permanently failed` errors, or rising `safescope_scan_jobs_total{status="failed"}` on `/api/v1/metrics` (admin-only).
- **Ownership verification abuse:** Repeated `ownership_verify_failed` or HTTP `429` on `/websites/*/challenges/*`.

---

## 2. Secret & Key Rotation Procedures

Never print secrets into chat, shell history, tickets, or Git. Always generate keys with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.

1. **`WEBHOOK_ENCRYPTION_KEY` (zero-downtime):**
   - Move existing key to `WEBHOOK_PREVIOUS_ENCRYPTION_KEYS`.
   - Set new strong random `WEBHOOK_ENCRYPTION_KEY`.
   - Restart `backend` and `worker`. Re-provision/rotate repo webhooks as convenient, then remove the retired key.
2. **Per-repository GitHub webhook secret:**
   - Call `POST /api/v1/repositories/{repo_id}/webhook/rotate` (or UI **Rotate Secret**).
   - Update GitHub webhook settings with the one-time secret shown in the modal.
   - Previous secret remains accepted briefly until the next rotation or `revoke`.
3. **`MFA_ENCRYPTION_KEY` (zero-downtime):**
   - Move existing key to `MFA_PREVIOUS_ENCRYPTION_KEYS`.
   - Set new strong random `MFA_ENCRYPTION_KEY`.
   - Restart `backend` and `worker`. Re-enroll or re-encrypt secrets before retiring old key.
4. **`SECRET_KEY` (JWT signing):**
   - Rotating invalidates all active 15-minute access tokens immediately. Users re-authenticate smoothly (or issue new tokens via rotated refresh cookies).
5. **`APP_DB_PASSWORD` (`safescope_app` role):**
   - Update PostgreSQL role password via migration-owner session, update `.env`, recreate `backend` and `worker`. Never grant `SUPERUSER` or `BYPASSRLS` to `safescope_app`.

---

## 3. Audit Log Retention Policy
- Retain `audit_logs` records for **at least 365 days** for security investigations and compliance traceability.
- Archive older records to encrypted, append-only cold storage before pruning (never delete rows from the active audit log without change approval).
- Never store passwords, JWTs, refresh tokens, TOTP secrets, recovery codes, webhook secrets, HMAC signatures, or challenge tokens in `audit_logs.details`.

---

## 4. PostgreSQL Backup & Disaster Recovery Drill
Use the repository scripts (never commit `.sql` backups):

- **Windows PowerShell:**
  ```powershell
  .\infrastructure\scripts\backup_postgres.ps1 -VerifyRestore
  ```
- **Linux / macOS / WSL2:**
  ```bash
  ./infrastructure/scripts/backup_postgres.sh --verify-restore
  ```

Recommended schedule: daily automated `pg_dump` with weekly isolated restore verification (`ON_ERROR_STOP=1`) and row-count check on `findings`, `repositories`, `websites`, `correlated_findings`, and `audit_logs`.

**Recovery Steps:**
1. Stop `backend`, `worker`, and `frontend` (`docker compose stop backend worker frontend`).
2. Restore verified backup into a clean PostgreSQL 16 database using migration-owner role (`safescope`).
3. Verify `alembic current` matches `0003_phase6_webhooks_ownership (head)` via `migrate` service.
4. Re-verify `safescope_app` has `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`.
5. Restart `backend`, `worker`, and `frontend`; verify `/api/v1/health` and Celery `ping`.

---

## 5. Container Compromise Containment
1. Stop affected container immediately (`docker compose stop worker` or `backend`).
2. Preserve logs (`docker compose logs --no-color > /secure/incident_logs.txt`) with restricted permissions.
3. Rotate `SECRET_KEY`, `WEBHOOK_ENCRYPTION_KEY`, `MFA_ENCRYPTION_KEY`, `APP_DB_PASSWORD`, and any active repo webhook secrets.
4. Rebuild images cleanly from verified source (`docker compose build --no-cache backend worker frontend`).
5. Validate RLS and runtime role identity (`safescope_app`) before reopening traffic.
