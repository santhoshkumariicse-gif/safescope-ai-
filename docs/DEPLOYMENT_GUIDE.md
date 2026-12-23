# SafeScope AI – Deployment & Hosting Guide (Phase 14)

## 1. Local Containerized Stack (Recommended for Live Demo)
```powershell
cd "d:\clg project"
Copy-Item .env.example .env
# Generate a strong SECRET_KEY:
# backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build
```
Services started:
- React Frontend (Nginx): `http://localhost:5173`
- FastAPI Backend (Swagger UI): `http://localhost:8000/docs`
- PostgreSQL 16 + Redis 7 + Celery worker

Optional isolated lab targets:
```powershell
docker compose --profile security up -d
```

## 2. Cloud Hosting Options (Free / Low-Cost Considerations)
| Layer | Candidate Free/Low-Cost Option | Key Restrictions to Note |
| --- | --- | --- |
| Frontend (React/Vite) | Vercel / Netlify / Cloudflare Pages | Set `VITE_API_BASE_URL` to HTTPS backend URL; free static hosting works reliably. |
| Backend (FastAPI) | Render / Railway / Fly.io | Free tiers sleep after inactivity (cold starts) and have limited RAM/CPU. |
| PostgreSQL | Neon / Supabase / Render Postgres | Free tiers have storage limits and idle pauses; enable automated backups. |
| Redis | Upstash Redis | Free tier request limits; verify TLS `rediss://` URL support. |
| Scanning Workers (Semgrep/ZAP) | **Self-hosted VM / Local Docker** | **Important:** Do NOT assume heavy SAST/DAST workers can run continuously on free serverless/web-service tiers due to CPU/memory timeouts and outbound scanning policies. |

## 3. Production Security Checklist
- [ ] Replace every placeholder secret in `.env` (`SECRET_KEY`, `POSTGRES_PASSWORD`, `GITHUB_WEBHOOK_SECRET`, `ZAP_API_KEY`).
- [ ] Set `APP_ENV=production` and restrict `CORS_ORIGINS` to your exact HTTPS frontend domain.
- [ ] Keep `ZAP_ALLOW_LOCAL_TESTING_TARGETS=false` and `ZAP_ALLOW_ACTIVE_SCAN=false` outside isolated staging labs.
- [ ] Configure HTTPS via reverse proxy (Caddy/Nginx + Let's Encrypt) or platform-managed TLS.
- [ ] Schedule periodic PostgreSQL `pg_dump` backups and monitor container health/logs.
