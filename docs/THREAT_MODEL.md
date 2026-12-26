# SafeScope AI v2.0 — Threat Model (STRIDE)

**Baseline:** Commit `cf187b749d2582b5ae5f88293b7d719bfd911228`  
**Methodology:** STRIDE applied across trust boundaries.

---

## Trust Boundaries
1. **TB-1 (Internet / User Browser ↔ Nginx Reverse Proxy):** Untrusted external HTTP(S) traffic, browser sessions, CORS.
2. **TB-2 (GitHub.com ↔ `POST /api/v1/webhooks/github`):** Unauthenticated external webhooks authenticated solely via HMAC-SHA256 (`X-Hub-Signature-256`).
3. **TB-3 (API Backend ↔ PostgreSQL / Redis):** Internal trust boundary carrying multi-tenant data and Celery task messages.
4. **TB-4 (Celery Worker ↔ Untrusted Repository / `semgrep` / `git clone`):** Highest-risk execution boundary — parses attacker-controlled source code and Git metadata.
5. **TB-5 (Celery Worker / OWASP ZAP ↔ External Target Websites):** Outbound HTTP/HTTPS scanning boundary vulnerable to SSRF, redirects, and DNS rebinding.
6. **TB-6 (ML Pipeline / Artifacts ↔ Database Findings):** Model deserialization (`joblib.load`) and explanation integrity.

---

## STRIDE Analysis

| ID | Threat Category | Boundary | Scenario | Existing Control | Gap / Risk | Target Phase |
| --- | --- | --- | --- | --- | --- | --- |
| **T-01** | **Spoofing** | TB-1 | Forged/replayed JWT or stolen `localStorage` token | HS256 JWT + `tv` revocation | Missing `tv` defaults to `1`; no refresh rotation; no MFA; `localStorage` | Phase 2 |
| **T-02** | **Spoofing** | TB-2 | Forged GitHub webhook or replayed event | HMAC-SHA256 `compare_digest` + unique `delivery_id` | Global repo slug match across orgs; no per-repo secret | Phase 6 |
| **T-03** | **Tampering** | TB-3 | Uninvited user joins `"Default Organization"` (`ENT-C01`) | First-user admin logic | **CRITICAL:** Anyone registering without `organization_name` joins default org | Phase 2 |
| **T-04** | **Tampering** | TB-4 | Malicious repo abuses git hooks, symlinks, or `.git` config | `shell=False`, minimal env | Missing `protocol.file.allow=never`, `core.symlinks=false`, `core.hooksPath=/dev/null`, non-root user | Phase 5 |
| **T-05** | **Tampering** | TB-6 | Tampered `.joblib` artifact leads to arbitrary pickle execution | Read-only volume mount `./ml:/ml:ro` | No SHA-256 artifact integrity verification before `joblib.load()` | Phase 4 / 7 |
| **T-06** | **Repudiation** | TB-1 / TB-3 | Analyst denies verifying finding or deleting repo | `audit_logs` & `finding_history` | No request correlation ID, no retention policy, no tamper-evident export | Phase 9 |
| **T-07** | **Info Disclosure** | TB-1 | OpenAPI schema exposure or verbose 500 errors | Security headers, Pydantic validation | `/docs`/`/openapi.json` enabled in prod; no global sanitized error handler | Phase 4 |
| **T-08** | **Info Disclosure** | TB-4 | Org B sets `local_path` pointing at Org A's repo inside `SEMGREP_ALLOWED_BASE_DIR` | Base-dir check only | Missing per-org subdirectory isolation (`org_<id>/`) | Phase 5 |
| **T-09** | **Info Disclosure** | TB-5 | SSRF via DNS rebinding or unverified victim domain | `url_validator.py` + dual active flags | Token-echo verification; fail-open DNS on `gaierror`; no ZAP egress firewall | Phase 6 |
| **T-10** | **Denial of Service** | TB-1 / TB-2 | Oversized payloads, login stuffing, report/ML spam, fork-bomb in scan | In-memory limiter, concurrency cap `2` | No body limit, not Redis-backed, no container CPU/RAM/PID limits | Phase 4, 5, 8 |
| **T-11** | **Elevation of Privilege** | TB-3 | Buggy query omits `organization_id` filter | App-layer SQLAlchemy filters | No PostgreSQL RLS defense-in-depth; missing DB FKs on migrated cols | Phase 3 |
| **T-12** | **Elevation of Privilege** | TB-4 | Compromised Semgrep/git escapes `root` worker container | Isolated venv only | Worker runs as `root` with `DATABASE_URL`/`SECRET_KEY` & no `cap_drop` | Phase 5, 7 |

---

## Key Security Invariants to Enforce
1. No uninvited account may ever join an existing organization.
2. No API query, background task, report, or local scan path may cross `organization_id`.
3. Every non-local-lab website must prove domain control via external DNS TXT or HTTPS `.well-known` challenge.
4. No scanner process may run as `root`, inherit application secrets, or access internal infrastructure networks.
5. ML predictions and scanner correlations must NEVER silently modify human `verification_status`.
