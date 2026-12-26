import hashlib
import hmac
import json
import os
import sys
import tempfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

# Configure isolated test environment BEFORE importing app modules
TEST_TMP = tempfile.mkdtemp(prefix="safescope_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_TMP}/test.db"
os.environ["REPORTS_DIR"] = f"{TEST_TMP}/reports"
os.environ["SEMGREP_ALLOWED_BASE_DIR"] = f"{TEST_TMP}/workspaces"
os.environ["GITHUB_WEBHOOK_SECRET"] = "test-webhook-secret"
os.environ["SECRET_KEY"] = "test-jwt-secret-key-at-least-32-chars"
os.environ["ZAP_ALLOW_LOCAL_TESTING_TARGETS"] = "false"
os.environ["USE_CELERY_WORKERS"] = "false"

Path(os.environ["SEMGREP_ALLOWED_BASE_DIR"]).mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings  # noqa: E402
get_settings.cache_clear()

from app.core.database import SessionLocal, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import Finding  # noqa: E402
from app.services.correlation_engine import compute_correlation  # noqa: E402
from app.services.dast_service import normalize_zap_alerts, run_zap_scan  # noqa: E402
from app.services.sast_service import normalize_semgrep_output, resolve_safe_repo_path  # noqa: E402
from app.utils.lifecycle import upsert_finding  # noqa: E402
from app.utils.url_validator import validate_target_url  # noqa: E402

init_db()
client = TestClient(app)


def _sign(body: bytes, secret: str = "test-webhook-secret") -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def _ensure_safescope_webhook_secret(monkeypatch):
    # Prevent cross-module env overrides when multiple pytest files run in one process
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_health_endpoint():
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_auth_rbac_and_repositories():
    # First registered user becomes admin
    r1 = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Admin User", "email": "admin@example.com", "password": "StrongPassword123"},
    )
    assert r1.status_code == 201, r1.text
    admin_token = r1.json()["access_token"]
    assert r1.json()["user"]["role"] == "admin"

    # Second user joins Default Organization ONLY via explicit admin invitation (ENT-C01 fix)
    inv = client.post(
        "/api/v1/users/invites",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"email": "analyst@example.com", "role": "analyst"},
    )
    assert inv.status_code == 201, inv.text
    r2 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Analyst User",
            "email": "analyst@example.com",
            "password": "StrongPassword123",
            "invite_token": inv.json()["invite_token"],
        },
    )
    assert r2.status_code == 201, r2.text
    analyst_token = r2.json()["access_token"]
    assert r2.json()["user"]["role"] == "analyst"

    # Analyst cannot access admin user list
    r_deny = client.get("/api/v1/users", headers={"Authorization": f"Bearer {analyst_token}"})
    assert r_deny.status_code == 403

    # Admin can access user list
    r_ok = client.get("/api/v1/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert r_ok.status_code == 200
    assert len(r_ok.json()) >= 2

    # Unauthenticated repository request rejected
    assert client.get("/api/v1/repositories").status_code == 401

    # Unauthorized repo flag rejected
    r_unauth = client.post(
        "/api/v1/repositories",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "name": "unauthorized-repo",
            "github_url": "https://github.com/org/demo",
            "is_authorized": False,
        },
    )
    assert r_unauth.status_code == 400

    # Authorized repo succeeds
    r_repo = client.post(
        "/api/v1/repositories",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "name": "juice-shop-test",
            "github_url": "https://github.com/test-org/juice-shop-test",
            "is_authorized": True,
        },
    )
    assert r_repo.status_code == 201


def test_ssrf_and_url_validator():
    ok, _ = validate_target_url("http://127.0.0.1:3000", allow_local_testing_targets=False)
    assert not ok
    ok, _ = validate_target_url("http://169.254.169.254/latest/meta-data/", allow_local_testing_targets=True)
    assert not ok
    ok, _ = validate_target_url("http://10.0.0.5/admin", allow_local_testing_targets=False)
    assert not ok
    ok, _ = validate_target_url("file:///etc/passwd", allow_local_testing_targets=True)
    assert not ok
    ok, _ = validate_target_url("http://localhost:3000", allow_local_testing_targets=True)
    assert ok


def test_website_ownership_and_active_scan_gates():
    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Private IP rejected by API
    r_bad = client.post(
        "/api/v1/websites",
        headers=headers,
        json={"name": "Internal", "url": "http://192.168.1.10", "environment": "staging"},
    )
    assert r_bad.status_code == 400

    # Production active scan rejected
    r_prod = client.post(
        "/api/v1/websites",
        headers=headers,
        json={
            "name": "Prod",
            "url": "https://example.com",
            "environment": "production",
            "active_scan_approved": True,
        },
    )
    assert r_prod.status_code == 400

    # DAST unverified ownership rejected
    with pytest.raises(PermissionError):
        run_zap_scan("https://example.com", "passive", 1, 1, ownership_verified=False, active_scan_approved=False)


def test_github_webhook_hmac_and_deduplication():
    payload = {
        "ref": "refs/heads/main",
        "after": "abcdef1234567890",
        "repository": {"full_name": "test-org/unlinked-repo"},
        "commits": [{"added": ["src/search.js"], "modified": ["src/app.js"], "removed": []}],
    }
    raw = json.dumps(payload).encode("utf-8")

    # Invalid signature rejected
    r_bad = client.post(
        "/api/v1/webhooks/github",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-001",
            "X-Hub-Signature-256": "sha256=deadbeef",
        },
    )
    assert r_bad.status_code == 401

    # Valid signature accepted
    r_ok = client.post(
        "/api/v1/webhooks/github",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-001",
            "X-Hub-Signature-256": _sign(raw),
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "recorded_no_linked_repo"

    # Duplicate delivery ignored
    r_dup = client.post(
        "/api/v1/webhooks/github",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-001",
            "X-Hub-Signature-256": _sign(raw),
        },
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["status"] == "duplicate_ignored"


def test_semgrep_path_traversal_and_normalizer():
    with pytest.raises(ValueError):
        resolve_safe_repo_path("C:/Windows/System32")

    raw_semgrep = {
        "results": [
            {
                "check_id": "js.security.sql-injection",
                "path": "src/routes/search.js",
                "start": {"line": 42},
                "extra": {
                    "message": "Potential SQL Injection via string concatenation",
                    "severity": "ERROR",
                    "lines": "const query = 'SELECT * FROM products WHERE q=' + req.query.q;",
                    "metadata": {"cwe": ["CWE-89"], "confidence": "HIGH"},
                },
            }
        ]
    }
    normalized = normalize_semgrep_output(raw_semgrep, repository_id=1, scan_job_id=1)
    assert len(normalized) == 1
    assert normalized[0]["category"] == "sql_injection"
    assert normalized[0]["severity"] == "high"
    assert normalized[0]["verification_status"] == "unverified"


def test_zap_normalizer_and_correlation_without_auto_confirm():
    alerts = [
        {
            "pluginId": "40018",
            "name": "SQL Injection",
            "description": "SQL injection may be possible on search parameter.",
            "cweid": "89",
            "url": "http://localhost:3000/rest/products/search?q=test",
            "method": "GET",
            "param": "q",
            "evidence": "SQL syntax error near...",
            "riskcode": "3",
            "confidence": "2",
        }
    ]
    dast_norm = normalize_zap_alerts(alerts, website_id=1, scan_job_id=2)
    assert len(dast_norm) == 1
    assert dast_norm[0]["category"] == "sql_injection"
    assert dast_norm[0]["verification_status"] == "unverified"

    db = SessionLocal()
    try:
        sast_raw = normalize_semgrep_output(
            {
                "results": [
                    {
                        "check_id": "js.sqli",
                        "path": "src/routes/products/search.js",
                        "start": {"line": 12},
                        "extra": {
                            "message": "Potential SQL Injection",
                            "severity": "ERROR",
                            "lines": "db.query('SELECT * FROM items WHERE q=' + req.query.q)",
                            "metadata": {"cwe": ["CWE-89"]},
                        },
                    }
                ]
            },
            repository_id=1,
            scan_job_id=1,
        )[0]
        sast_raw["organization_id"] = 1
        f_sast, status1 = upsert_finding(db, sast_raw)
        assert status1 == "created"

        # Lifecycle test: fixed -> reopened
        f_sast.lifecycle_status = "fixed"
        db.commit()
        f_sast, status2 = upsert_finding(db, sast_raw)
        assert status2 == "reopened"
        assert f_sast.lifecycle_status == "reopened"

        dast_norm[0]["organization_id"] = 1
        f_dast, _ = upsert_finding(db, dast_norm[0])
        db.commit()

        score, signals, _ = compute_correlation(f_sast, f_dast)
        assert score >= 0.75
        assert "matching_category" in signals
        assert "matching_cwe" in signals
        assert "path_endpoint_overlap" in signals
    finally:
        db.close()


def test_correlation_ml_shap_dashboard_and_pdf_report():
    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Default same_app_only=True conservatively skips distinct inferred app keys (repo:1 vs owasp_juice_shop)
    r_corr_default = client.post("/api/v1/correlations/run", headers=headers)
    assert r_corr_default.status_code == 200
    assert r_corr_default.json()["same_app_only"] is True
    assert r_corr_default.json()["skipped_cross_app"] >= 1

    # Explicit unscoped run correlates the sample SAST/DAST fixtures into a candidate match
    r_corr = client.post("/api/v1/correlations/run?same_app_only=false", headers=headers)
    assert r_corr.status_code == 200
    assert r_corr.json()["created"] >= 1

    # Confirm correlated pair is NOT auto-confirmed
    pairs = client.get("/api/v1/correlations", headers=headers).json()
    assert all(p["verification_status"] in {"candidate_match", "unverified"} for p in pairs)

    # Run ML baseline scoring
    r_ml = client.post("/api/v1/ml/predict-all", headers=headers)
    assert r_ml.status_code == 200
    assert r_ml.json()["scored"] >= 2

    # Check SHAP endpoint returns clear disclaimer
    findings = client.get("/api/v1/findings", headers=headers).json()
    fid = findings[0]["id"]
    r_exp = client.get(f"/api/v1/ml/explain/{fid}", headers=headers)
    assert r_exp.status_code == 200
    assert "NOT proof" in r_exp.json()["disclaimer"]

    # Dashboard overview
    r_dash = client.get("/api/v1/dashboard/overview", headers=headers)
    assert r_dash.status_code == 200
    assert r_dash.json()["summary"]["total_findings"] >= 2

    # Root-cause grouped findings endpoint
    r_grp = client.get("/api/v1/findings/grouped", headers=headers)
    assert r_grp.status_code == 200
    assert r_grp.json()["root_cause_groups_count"] >= 1
    assert r_grp.json()["raw_findings_count"] >= r_grp.json()["root_cause_groups_count"]

    # Same-app scoping option in correlation engine
    r_corr_scoped = client.post("/api/v1/correlations/run?same_app_only=true", headers=headers)
    assert r_corr_scoped.status_code == 200
    assert r_corr_scoped.json()["same_app_only"] is True

    # PDF Report generation & download
    r_rep = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"title": "Pytest Verification Report"},
    )
    assert r_rep.status_code == 200
    rep_id = r_rep.json()["id"]
    r_dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=headers)
    assert r_dl.status_code == 200
    assert r_dl.headers["content-type"] == "application/pdf"
    assert r_dl.content.startswith(b"%PDF")


def test_shap_pipeline_unwrap_smoke_test(tmp_path):
    """Verify sklearn Pipeline -> shap.TreeExplainer unwrapping works with installed versions."""
    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from app.services.shap_service import explain_finding

    rng = np.random.default_rng(42)
    X_tmp = rng.random((30, 10))
    y_tmp = np.array(["likely_valid", "needs_manual_review", "likely_false_positive"] * 10)
    pipe = Pipeline([("imputer", SimpleImputer(strategy="median")), ("clf", RandomForestClassifier(n_estimators=10, random_state=42))])
    pipe.fit(X_tmp, y_tmp)

    model_file = tmp_path / "tmp_rf.joblib"
    joblib.dump(pipe, model_file)

    prev_path = os.environ.get("ML_MODEL_PATH")
    os.environ["ML_MODEL_PATH"] = str(model_file)
    get_settings.cache_clear()
    try:
        db = SessionLocal()
        try:
            f = db.query(Finding).first()
            assert f is not None
            exp = explain_finding(f)
            assert exp["mode"] == "shap_tree_explainer"
            assert len(exp["contributions"]) == 10
            assert "NOT proof" in exp["disclaimer"]
        finally:
            db.close()
    finally:
        if prev_path is None:
            os.environ.pop("ML_MODEL_PATH", None)
        else:
            os.environ["ML_MODEL_PATH"] = prev_path
        get_settings.cache_clear()


def test_regression_report_xml_escape_and_unique_filenames():
    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    r1 = client.post("/api/v1/reports/generate", headers=headers, json={"title": "Report <A & B> 'Test'"})
    r2 = client.post("/api/v1/reports/generate", headers=headers, json={"title": "Report <A & B> 'Test'"})
    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text
    assert r1.json()["file_name"] != r2.json()["file_name"]
    dl = client.get(f"/api/v1/reports/{r1.json()['id']}/download", headers=headers)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")


def test_regression_webhook_malformed_json_and_exact_repo_matching():
    bad_json = b"{not valid json"
    r1 = client.post(
        "/api/v1/webhooks/github",
        content=bad_json,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-bad-json-1",
            "X-Hub-Signature-256": _sign(bad_json),
        },
    )
    assert r1.status_code == 400

    list_json = b"[]"
    r2 = client.post(
        "/api/v1/webhooks/github",
        content=list_json,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-list-json-1",
            "X-Hub-Signature-256": _sign(list_json),
        },
    )
    assert r2.status_code == 400

    # Ensure substring 'test-org/juice-shop' does NOT match registered 'test-org/juice-shop-test'
    spoof = json.dumps({"repository": {"full_name": "test-org/juice-shop"}, "ref": "refs/heads/main"}).encode()
    r3 = client.post(
        "/api/v1/webhooks/github",
        content=spoof,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-spoof-slug-1",
            "X-Hub-Signature-256": _sign(spoof),
        },
    )
    assert r3.status_code == 200
    assert r3.json()["status"] == "recorded_no_linked_repo"


def test_regression_auth_whitespace_last_admin_and_repo_url_scheme():
    # Whitespace-only full name rejected
    r_ws = client.post(
        "/api/v1/auth/register",
        json={"full_name": "   ", "email": "ws@example.com", "password": "StrongPassword123"},
    )
    assert r_ws.status_code == 400

    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    admin_id = login.json()["user"]["id"]

    # Last active admin cannot demote self
    r_demote = client.patch(f"/api/v1/users/{admin_id}/role", headers=headers, json={"role": "viewer"})
    assert r_demote.status_code == 400

    # Invalid repository URL scheme rejected
    r_url = client.post(
        "/api/v1/repositories",
        headers=headers,
        json={"name": "bad-scheme", "github_url": "javascript:alert(1)", "is_authorized": True},
    )
    assert r_url.status_code == 400


def test_regression_semgrep_snippet_blocks_path_traversal():
    raw = {
        "results": [
            {
                "check_id": "test.rule",
                "path": "C:/Windows/System32/drivers/etc/hosts",
                "start": {"line": 1},
                "extra": {"message": "Test", "severity": "ERROR", "lines": "requires login", "metadata": {}},
            }
        ]
    }
    res = normalize_semgrep_output(raw, repository_id=1, scan_job_id=1)
    assert len(res) == 1
    assert res[0]["evidence"] is None


def test_regression_production_secret_validation():
    from app.core.config import Settings

    s = Settings(_env_file=None, APP_ENV="production", SECRET_KEY="dev-only-change-me-safescope-local-secret-key-2026")
    with pytest.raises(RuntimeError):
        s.validate_production_secrets()


def test_regression_report_download_blocks_outside_reports_dir():
    from app.models.models import Report

    db = SessionLocal()
    try:
        evil = Report(
            organization_id=1,
            title="Traversal Test",
            file_name="evil.pdf",
            file_path="C:/Windows/System32/drivers/etc/hosts",
            findings_count=0,
        )
        db.add(evil)
        db.commit()
        db.refresh(evil)
        evil_id = evil.id
    finally:
        db.close()

    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    r = client.get(f"/api/v1/reports/{evil_id}/download", headers=headers)
    assert r.status_code == 403


def test_ml_batch_prediction_parity_and_edge_cases(tmp_path):
    """Prove vectorized score_findings_batch() matches score_finding() identically."""
    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from app.services.ml_service import rule_baseline_predict, score_finding, score_findings_batch

    def _make_sample_findings():
        return [
            Finding(
                source="owasp_zap",
                rule_id="40018",
                category="sql_injection",
                title="SQL Injection",
                severity="high",
                scanner_confidence="high",
                cwe_id="CWE-89",
                parameter="q",
                evidence="SQL syntax error near line 1",
                seen_count=3,
            ),
            Finding(
                source="semgrep",
                rule_id="js.xss",
                category="xss",
                title="Cross-Site Scripting",
                severity="medium",
                scanner_confidence="medium",
                cwe_id="CWE-79",
                parameter=None,
                evidence="res.send(req.query.name)",
                seen_count=1,
            ),
            Finding(
                source="owasp_zap",
                rule_id="10038",
                category="security_misconfiguration",
                title="CSP Not Set",
                severity="low",
                scanner_confidence="low",
                cwe_id=None,
                parameter=None,
                evidence=None,
                seen_count=0,
            ),
            Finding(
                source=None,
                rule_id="edge.unknown",
                category=None,
                title="Unknown / Missing Fields",
                severity=None,
                scanner_confidence=None,
                cwe_id=None,
                parameter=None,
                evidence="x" * 1200,
                seen_count=25,
            ),
        ]

    # 1. Empty list edge case
    assert score_findings_batch([]) == {"scored": 0, "mode": "no_findings"}

    # 2. Fallback rule-baseline parity (when no trained model exists)
    prev_path = os.environ.get("ML_MODEL_PATH")
    prev_meta = os.environ.get("ML_METADATA_PATH")
    os.environ["ML_MODEL_PATH"] = str(tmp_path / "does_not_exist.joblib")
    os.environ["ML_METADATA_PATH"] = str(tmp_path / "does_not_exist.json")
    get_settings.cache_clear()
    try:
        fb_batch = _make_sample_findings()
        res_fb = score_findings_batch(fb_batch)
        assert res_fb == {"scored": len(fb_batch), "mode": "rule_baseline_fallback"}
        for f in fb_batch:
            exp_pred, exp_conf, exp_ver = rule_baseline_predict(f)
            assert f.ml_prediction == exp_pred
            assert f.ml_confidence == round(exp_conf, 4)
            assert f.ml_model_version == exp_ver

        # 3. Trained Pipeline (non-alphabetical class order check + single-item + multi-item batch parity)
        rng = np.random.default_rng(7)
        X_train = rng.random((60, 10))
        y_train = np.array(["needs_manual_review", "likely_valid", "likely_false_positive"] * 20)
        pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("clf", RandomForestClassifier(n_estimators=25, random_state=42)),
        ])
        pipe.fit(X_train, y_train)
        model_file = tmp_path / "parity_rf.joblib"
        meta_file = tmp_path / "parity_rf_meta.json"
        joblib.dump(pipe, model_file)
        meta_file.write_text(json.dumps({"model_version": "rf-parity-test-v1"}), encoding="utf-8")

        os.environ["ML_MODEL_PATH"] = str(model_file)
        os.environ["ML_METADATA_PATH"] = str(meta_file)
        get_settings.cache_clear()

        # Single-item batch parity
        one_single = _make_sample_findings()[:1]
        one_batch = _make_sample_findings()[:1]
        score_finding(one_single[0])
        assert score_findings_batch(one_batch) == {"scored": 1, "mode": "random_forest"}
        assert one_batch[0].ml_prediction == one_single[0].ml_prediction
        assert one_batch[0].ml_confidence == one_single[0].ml_confidence
        assert one_batch[0].ml_model_version == "rf-parity-test-v1"

        # Multi-item batch parity (including edge cases with None fields and long evidence)
        indiv_items = _make_sample_findings()
        batch_items = _make_sample_findings()
        indiv_results = [score_finding(f) for f in indiv_items]
        batch_summary = score_findings_batch(batch_items)
        assert batch_summary == {"scored": len(batch_items), "mode": "random_forest"}
        for f_ind, r_ind, f_bat in zip(indiv_items, indiv_results, batch_items):
            assert f_bat.ml_prediction == f_ind.ml_prediction == r_ind["prediction"]
            assert f_bat.ml_confidence == f_ind.ml_confidence == r_ind["confidence"]
            assert f_bat.ml_model_version == f_ind.ml_model_version == r_ind["model_version"]
            assert f_bat.ml_prediction in {"likely_valid", "needs_manual_review", "likely_false_positive"}

        # End-to-end API parity on DB findings with trained model loaded
        login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        db = SessionLocal()
        try:
            db_findings = db.query(Finding).order_by(Finding.id.asc()).all()
            expected_by_id = {f.id: score_finding(f) for f in db_findings}
            db.rollback()
        finally:
            db.close()

        r_api = client.post("/api/v1/ml/predict-all", headers=headers)
        assert r_api.status_code == 200
        assert r_api.json() == {"scored": len(expected_by_id), "mode": "random_forest"}
        persisted = client.get("/api/v1/findings", headers=headers).json()
        assert len(persisted) == len(expected_by_id)
        for row in persisted:
            exp = expected_by_id[row["id"]]
            assert row["ml_prediction"] == exp["prediction"]
            assert row["ml_confidence"] == exp["confidence"]
            assert row["ml_model_version"] == exp["model_version"]
    finally:
        if prev_path is None:
            os.environ.pop("ML_MODEL_PATH", None)
        else:
            os.environ["ML_MODEL_PATH"] = prev_path
        if prev_meta is None:
            os.environ.pop("ML_METADATA_PATH", None)
        else:
            os.environ["ML_METADATA_PATH"] = prev_meta
        get_settings.cache_clear()


def test_v1_multi_org_isolation_logout_audit_and_hardening():
    """Verify real multi-organization isolation, token revocation, viewer redaction,
    paginated findings, correlation review, scan cancel, stale recovery, and headers."""
    from datetime import datetime, timedelta, timezone
    from app.models.models import ScanJob
    from app.services.event_manager import recover_stale_jobs

    # 1. Health readiness + security headers
    r_h = client.get("/api/v1/health")
    assert r_h.status_code == 200
    assert r_h.json()["database_ok"] is True
    assert r_h.headers.get("x-content-type-options") == "nosniff"
    assert r_h.headers.get("x-frame-options") == "DENY"

    # 2. Register two independent organizations
    org_a = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Org Alpha Admin",
            "email": "alpha-admin@example.com",
            "password": "StrongPassword123",
            "organization_name": "Org Alpha",
        },
    )
    assert org_a.status_code == 201, org_a.text
    a_token = org_a.json()["access_token"]
    a_headers = {"Authorization": f"Bearer {a_token}"}

    org_b = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Org Beta Admin",
            "email": "beta-admin@example.com",
            "password": "StrongPassword123",
            "organization_name": "Org Beta",
        },
    )
    assert org_b.status_code == 201, org_b.text
    b_token = org_b.json()["access_token"]
    b_headers = {"Authorization": f"Bearer {b_token}"}
    assert org_a.json()["user"]["organization_id"] != org_b.json()["user"]["organization_id"]

    # 3. Org Alpha creates repo, website, report, and queued scan job
    repo_a = client.post(
        "/api/v1/repositories",
        headers=a_headers,
        json={"name": "alpha-repo", "github_url": "https://github.com/alpha-org/alpha-repo", "is_authorized": True},
    )
    assert repo_a.status_code == 201
    repo_a_id = repo_a.json()["id"]

    site_a = client.post(
        "/api/v1/websites",
        headers=a_headers,
        json={"name": "alpha-site", "url": "https://alpha.example.com", "environment": "staging"},
    )
    assert site_a.status_code == 201
    site_a_id = site_a.json()["id"]
    # Phase 6: self-echo verification_token is disabled/hidden for non-local_lab targets
    assert site_a.json()["verification_token"] is None
    ch_a = client.post(f"/api/v1/websites/{site_a_id}/challenges/dns-txt", headers=a_headers)
    assert ch_a.status_code == 201
    site_a_tok = ch_a.json()["expected_value"]

    rep_a = client.post("/api/v1/reports/generate", headers=a_headers, json={"title": "Alpha Confidential"})
    assert rep_a.status_code == 200
    rep_a_id = rep_a.json()["id"]

    # 4. Org Beta MUST NOT see or act on ANY Org Alpha resource
    assert client.get("/api/v1/repositories", headers=b_headers).json() == []
    assert client.delete(f"/api/v1/repositories/{repo_a_id}", headers=b_headers).status_code == 404
    assert client.get("/api/v1/websites", headers=b_headers).json() == []
    assert client.post(f"/api/v1/websites/{site_a_id}/verify", headers=b_headers, json={"verification_token": site_a_tok}).status_code == 404
    assert client.get(f"/api/v1/websites/{site_a_id}/challenges", headers=b_headers).status_code == 404
    assert client.delete(f"/api/v1/websites/{site_a_id}", headers=b_headers).status_code == 404
    assert client.get("/api/v1/findings/paginated", headers=b_headers).json()["total"] == 0
    assert client.get("/api/v1/reports", headers=b_headers).json() == []
    assert client.get(f"/api/v1/reports/{rep_a_id}/download", headers=b_headers).status_code == 404
    assert client.post(f"/api/v1/scans/sast/{repo_a_id}", headers=b_headers).status_code == 404
    assert client.post(f"/api/v1/scans/dast/{site_a_id}", headers=b_headers, json={"mode": "passive"}).status_code == 404

    # 5. Viewer in Org Alpha cannot see verification_token
    viewer = client.post(
        "/api/v1/users",
        headers=a_headers,
        json={"full_name": "Alpha Viewer", "email": "alpha-viewer@example.com", "password": "StrongPassword123", "role": "viewer"},
    )
    assert viewer.status_code == 201
    v_login = client.post("/api/v1/auth/login", json={"email": "alpha-viewer@example.com", "password": "StrongPassword123"})
    v_headers = {"Authorization": f"Bearer {v_login.json()['access_token']}"}
    v_sites = client.get("/api/v1/websites", headers=v_headers).json()
    assert len(v_sites) == 1 and v_sites[0]["verification_token"] is None

    # 6. Audit logs endpoint scoped to org admin
    logs_a = client.get("/api/v1/users/audit-logs", headers=a_headers)
    assert logs_a.status_code == 200 and len(logs_a.json()) >= 2
    assert client.get("/api/v1/users/audit-logs", headers=v_headers).status_code == 403

    # 7. Scan cancel & stale recovery
    db = SessionLocal()
    try:
        queued = ScanJob(
            organization_id=org_a.json()["user"]["organization_id"],
            scan_type="sast",
            status="queued",
            trigger_source="test",
            repository_id=repo_a_id,
            target_name="alpha-repo",
        )
        stale = ScanJob(
            organization_id=org_a.json()["user"]["organization_id"],
            scan_type="dast_passive",
            status="running",
            trigger_source="test",
            website_id=site_a_id,
            target_name="alpha-site",
            started_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        db.add_all([queued, stale])
        db.commit()
        db.refresh(queued)
        db.refresh(stale)
        queued_id, stale_id = queued.id, stale.id
    finally:
        db.close()

    # Beta cannot cancel Alpha's scan
    assert client.post(f"/api/v1/scans/{queued_id}/cancel", headers=b_headers).status_code == 404
    r_cancel = client.post(f"/api/v1/scans/{queued_id}/cancel", headers=a_headers)
    assert r_cancel.status_code == 200 and r_cancel.json()["status"] == "cancelled"

    db = SessionLocal()
    try:
        recovered = recover_stale_jobs(db, max_age_minutes=30)
        assert recovered >= 1
        assert db.get(ScanJob, stale_id).status == "failed"
    finally:
        db.close()

    # 8. ML status discloses non-production validation
    ml_st = client.get("/api/v1/ml/status", headers=a_headers).json()
    assert ml_st["production_validated"] is False
    assert "NOT production-validated" in ml_st["evaluation_disclaimer"]

    # 9. Correlation review endpoint (using default org admin)
    def_login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword123"})
    def_headers = {"Authorization": f"Bearer {def_login.json()['access_token']}"}
    def_pairs = client.get("/api/v1/correlations", headers=def_headers).json()
    assert len(def_pairs) >= 1
    r_rev = client.patch(
        f"/api/v1/correlations/{def_pairs[0]['id']}",
        headers=def_headers,
        json={"verification_status": "insufficient_evidence"},
    )
    assert r_rev.status_code == 200 and r_rev.json()["verification_status"] == "insufficient_evidence"
    # Beta cannot review default org's pair
    assert client.patch(
        f"/api/v1/correlations/{def_pairs[0]['id']}",
        headers=b_headers,
        json={"verification_status": "rejected"},
    ).status_code == 404

    # 10. Server-side pagination + search
    r_pag = client.get("/api/v1/findings/paginated?limit=1&offset=0", headers=def_headers)
    assert r_pag.status_code == 200 and len(r_pag.json()["items"]) == 1 and r_pag.json()["total"] >= 2

    # 11. Server-side logout immediately revokes token
    r_lo = client.post("/api/v1/auth/logout", headers=b_headers)
    assert r_lo.status_code == 200 and r_lo.json()["tokens_revoked"] is True
    assert client.get("/api/v1/auth/me", headers=b_headers).status_code == 401

    # 12. Change password rotates token and revokes old one
    r_pw = client.post(
        "/api/v1/auth/change-password",
        headers=v_headers,
        json={"current_password": "StrongPassword123", "new_password": "NewStrongPassword456"},
    )
    assert r_pw.status_code == 200
    assert client.get("/api/v1/auth/me", headers=v_headers).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {r_pw.json()['access_token']}"}).status_code == 200
