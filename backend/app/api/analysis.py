from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import CorrelatedFinding, Finding, User
from app.schemas.schemas import CorrelatedFindingOut
from app.services.correlation_engine import run_correlation
from app.services.ml_service import load_model_bundle, score_finding
from app.services.shap_service import explain_finding, shap_is_available

corr_router = APIRouter(prefix="/correlations", tags=["Evidence Correlation"])
ml_router = APIRouter(prefix="/ml", tags=["ML & SHAP Explainability"])


@corr_router.get("", response_model=list[CorrelatedFindingOut])
def list_correlations(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(CorrelatedFinding).order_by(CorrelatedFinding.correlation_score.desc()).all()


@corr_router.post("/run")
def execute_correlation(
    same_app_only: bool = Query(default=False, description="Skip cross-application SAST/DAST pairs"),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    return run_correlation(db, same_app_only=same_app_only)


@ml_router.get("/status")
def ml_status(_: User = Depends(get_current_user)):
    model, meta = load_model_bundle()
    return {
        "model_loaded": model is not None,
        "shap_available": shap_is_available(),
        "metadata": meta,
    }


@ml_router.post("/predict-all")
def predict_all_findings(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    findings = db.query(Finding).all()
    modes = set()
    for f in findings:
        res = score_finding(f)
        modes.add(res["mode"])
    db.commit()
    return {
        "scored": len(findings),
        "mode": ", ".join(sorted(modes)) if modes else "no_findings",
    }


@ml_router.get("/explain/{finding_id}")
def get_explanation(
    finding_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    explanation = explain_finding(finding)
    db.commit()
    return explanation
