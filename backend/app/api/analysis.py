from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import enforce_rate_limit
from app.models.models import AuditLog, CorrelatedFinding, Finding, User
from app.schemas.schemas import CorrelatedFindingOut, CorrelationReviewRequest
from app.services.correlation_engine import run_correlation
from app.services.ml_service import FEATURE_NAMES, load_model_bundle, score_findings_batch
from app.services.shap_service import explain_finding, shap_is_available

corr_router = APIRouter(prefix="/correlations", tags=["Evidence Correlation"])
ml_router = APIRouter(prefix="/ml", tags=["ML & SHAP Explainability"])


@corr_router.get("", response_model=list[CorrelatedFindingOut])
def list_correlations(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(CorrelatedFinding)
        .filter(CorrelatedFinding.organization_id == current_user.organization_id)
        .order_by(CorrelatedFinding.correlation_score.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@corr_router.post("/run")
def execute_correlation(
    same_app_only: bool = Query(default=True, description="Skip cross-application SAST/DAST pairs"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    return run_correlation(
        db,
        same_app_only=same_app_only,
        organization_id=current_user.organization_id,
    )


@corr_router.patch("/{corr_id}", response_model=CorrelatedFindingOut)
def review_correlation(
    corr_id: int,
    payload: CorrelationReviewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    pair = (
        db.query(CorrelatedFinding)
        .filter(
            CorrelatedFinding.id == corr_id,
            CorrelatedFinding.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not pair:
        raise HTTPException(status_code=404, detail="Correlated finding pair not found.")
    old_status = pair.verification_status
    pair.verification_status = payload.verification_status
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="correlation_review",
            resource=f"correlation:{pair.id}",
            details=f"{old_status} -> {payload.verification_status}",
        )
    )
    db.commit()
    db.refresh(pair)
    return pair


@ml_router.get("/status")
def ml_status(_: User = Depends(get_current_user)):
    model, meta = load_model_bundle()
    return {
        "model_loaded": model is not None,
        "shap_available": shap_is_available(),
        "feature_count": len(FEATURE_NAMES),
        "production_validated": False,
        "evaluation_disclaimer": (
            "Model inference is operational for triage prioritization only. "
            "Historical evaluation covers two lab applications (OWASP Juice Shop -> WebGoat) "
            "with high label-proxy separability; it is NOT production-validated."
        ),
        "metadata": meta,
    }


@ml_router.post("/predict-all")
def predict_all_findings(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    enforce_rate_limit(
        request,
        "ml_predict_all",
        get_settings().ML_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
    )
    findings = db.query(Finding).filter(Finding.organization_id == current_user.organization_id).all()
    result = score_findings_batch(findings)
    db.commit()
    return result


@ml_router.get("/explain/{finding_id}")
def get_explanation(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .filter(Finding.id == finding_id, Finding.organization_id == current_user.organization_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    explanation = explain_finding(finding)
    db.commit()
    return explanation
