# SafeScope AI – Live UI Verification Report

**Date:** 2026-12-24  
**Environment:** Windows 10 Home (`15.7 GB` RAM, WSL 2, Docker `29.10.2`), Google Chrome via Chrome DevTools MCP (`1440×900` desktop `dpr=1`; `390×844` mobile `dpr=2`)  
**URL Verified:** `http://127.0.0.1:5173` (Nginx proxy → FastAPI `127.0.0.1:8000` → PostgreSQL 16)

---

## 1. Live API & Proxy Verification (`VERIFIED`)
- `GET http://127.0.0.1:5173/api/v1/health` → `200 OK` (`database_backend: "postgresql"`, `celery_enabled: true`, `ml_model_loaded: true`, `shap_available: true`).
  - *Issue caught & fixed:* Immediately after `docker compose restart backend`, Nginx cached the old backend IP and returned `502 Bad Gateway`; restarting `frontend` refreshed Docker DNS immediately.
- `GET http://127.0.0.1:5173` → `200 OK`.
- `GET /api/v1/findings/grouped` → `RAW=499 | GROUPS=13 | REDUCTION=97.39%`.
- `GET /api/v1/correlations` → `12` unscoped pairs returned, top score `0.85` (`unverified`).
- `GET /api/v1/reports` → `2` real PDF reports stored.

## 2. Browser Console & Network Verification (`VERIFIED`)
- **Console errors:** `0`
- **Console warnings:** `0`
- **Failed network requests:** `0` (all returned HTTP `200`/`304`, including Google Fonts Inter & JetBrains Mono).
- **Mobile horizontal overflow (`390×844`):** `false` (`scrollWidth: 390 === innerWidth: 390`).
- **Accessibility / DevTools notices recorded:** missing `autocomplete` / `id` / `htmlFor` attributes on some form fields (non-blocking).

## 3. Genuine Screenshots Captured (`submission/screenshots/`)
| File | Viewport | Page / Mode | Status |
| --- | --- | --- | --- |
| `01_login_desktop.png` | `1440×900` | `/login` (live app) | `VERIFIED` |
| `02_overview_preview_desktop.png` | `1440×900` | `/` (clearly labelled UI Preview Mode) | `VERIFIED` |
| `03_findings_preview_desktop.png` | `1440×900` | `/findings` (UI Preview Mode) | `VERIFIED` |
| `04_ai_correlation_preview_desktop.png` | `1440×900` | `/ai-analysis` (UI Preview Mode) | `VERIFIED` |
| `05_reports_preview_desktop.png` | `1440×900` | `/reports` (UI Preview Mode) | `VERIFIED` |
| `06_overview_preview_mobile.png` | `390×844` | `/` (mobile, UI Preview Mode) | `VERIFIED` |

*(Honesty note: Authenticated live PostgreSQL pages were verified via REST API above; browser screenshots of authenticated pages require interactive sign-in by the user and are therefore marked `NOT VERIFIED` visually — Preview Mode screenshots are explicitly named `*_preview_*` so they are never mistaken for live DB scan results.)*

## 4. Visual / CSS Bugs Found & Fixed After Capture
1. **Input icon overlap on `/login` & `/findings`:** `.cyber-input` sat outside `@layer components`, overriding Tailwind `pl-9`/`pl-10`. Moved `.cyber-*` classes inside `@layer components` in `frontend/src/index.css`.
2. **Pie chart label clipping on Overview:** Reduced `outerRadius` `88` → `72` and shortened labels (`review`, `likely FP`, `likely valid`) in `frontend/src/pages/Overview.jsx`.
3. **Bar chart hover cursor contrast:** Set dark translucent `cursor={{ fill: 'rgba(255, 255, 255, 0.05)' }}` on Recharts `<Tooltip />`.
4. **Findings badge wrapping:** Added `whitespace-nowrap` and `shrink-0` to `StatusBadge` in `frontend/src/components/UI.jsx`.

*(Re-run `docker compose up -d --build frontend` when online to see those CSS polish fixes inside the Nginx container; local `npm.cmd run build` verified cleanly below.)*
