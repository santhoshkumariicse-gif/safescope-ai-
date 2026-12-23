# Authorized Test Targets (OWASP Juice Shop & WebGoat)

> **Important:** Never run Semgrep against repositories you lack permission to scan, and never run OWASP ZAP against websites without explicit written authorization.

For testing and IEEE research evaluation (Phases 6, 7, 10, 13), use deliberately vulnerable training applications running in an isolated local Docker network:

## 1. OWASP Juice Shop
```powershell
docker run --rm -p 3000:3000 bkimminich/juice-shop
```
- Local URL: `http://localhost:3000`
- Remember: By default SafeScope AI blocks loopback/private IP addresses to prevent SSRF. Only set `ZAP_ALLOW_LOCAL_TESTING_TARGETS=true` in your isolated lab `.env` when scanning local Docker training targets.

## 2. OWASP WebGoat
```powershell
docker run --rm -p 8081:8080 -p 9090:9090 webgoat/webgoat
```
- Local URL: `http://localhost:8081/WebGoat`

## 3. Recording Ground Truth for ML & Evaluation
Never fabricate labels or results. Record independently verified true positives and false positives in `ml/datasets/verified_findings.csv` following the schema documented in `ml/README.md`.
