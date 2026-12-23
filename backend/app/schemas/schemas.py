from datetime import datetime
from typing import Any, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    full_name: str
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class RoleUpdateRequest(BaseModel):
    role: Literal["admin", "analyst", "viewer"]


class RepositoryCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    github_url: str = Field(min_length=8, max_length=500)
    local_path: Optional[str] = Field(default=None, max_length=500)
    default_branch: str = Field(default="main", min_length=1, max_length=100)
    is_authorized: bool = False


class RepositoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    github_url: str
    local_path: Optional[str]
    default_branch: str
    is_authorized: bool
    webhook_active: bool
    last_scan_status: Optional[str]
    created_at: datetime


class WebsiteCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    url: str = Field(min_length=8, max_length=500)
    environment: Literal["staging", "local_lab", "production"] = "staging"
    active_scan_approved: bool = False


class WebsiteVerifyRequest(BaseModel):
    verification_token: str = Field(min_length=8, max_length=120)


class WebsiteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    url: str
    environment: str
    verification_token: str
    ownership_verified: bool
    active_scan_approved: bool
    last_scan_status: Optional[str]
    created_at: datetime


class DASTScanRequest(BaseModel):
    mode: Literal["passive", "active"] = "passive"


class GitHubEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    delivery_id: str
    event_type: str
    repository_full_name: str
    branch: Optional[str]
    commit_sha: Optional[str]
    changed_files: List[str]
    signature_valid: bool
    processing_status: str
    created_at: datetime


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    scan_type: str
    status: str
    trigger_source: str
    target_name: Optional[str]
    findings_count: int
    duration_seconds: Optional[float]
    error_message: Optional[str]
    repository_id: Optional[int]
    website_id: Optional[int]
    created_at: datetime
    completed_at: Optional[datetime]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    fingerprint: str
    repository_id: Optional[int]
    website_id: Optional[int]
    source: str
    rule_id: str
    category: str
    title: str
    description: Optional[str]
    severity: str
    scanner_confidence: Optional[str]
    verification_status: str
    lifecycle_status: str
    file_path: Optional[str]
    line_number: Optional[int]
    endpoint: Optional[str]
    http_method: Optional[str]
    parameter: Optional[str]
    evidence: Optional[str]
    cwe_id: Optional[str]
    ml_prediction: Optional[str]
    ml_confidence: Optional[float]
    ml_model_version: Optional[str]
    shap_explanation: Optional[dict[str, Any]]
    seen_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime


class FindingUpdateRequest(BaseModel):
    verification_status: Optional[Literal["unverified", "confirmed", "needs_review", "false_positive"]] = None
    lifecycle_status: Optional[Literal["open", "fixed", "recurring", "reopened"]] = None
    notes: Optional[str] = Field(default=None, max_length=1000)


class CorrelatedFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    sast_finding_id: int
    dast_finding_id: int
    category: str
    correlation_score: float
    matched_signals: List[str]
    rationale: str
    verification_status: str
    created_at: datetime


class ReportCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    file_name: str
    findings_count: int
    created_at: datetime
