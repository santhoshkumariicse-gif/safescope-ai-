from datetime import datetime
from typing import Any, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    organization_id: Optional[int] = None
    full_name: str
    email: EmailStr
    role: str
    mfa_enabled: bool = False
    is_active: bool
    created_at: datetime


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    slug: str
    created_at: datetime


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    organization_name: Optional[str] = Field(default=None, max_length=160)
    invite_token: Optional[str] = Field(default=None, max_length=200)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UserCreateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: Literal["admin", "analyst", "viewer"] = "analyst"


class InviteCreateRequest(BaseModel):
    email: EmailStr
    role: Literal["admin", "analyst", "viewer"] = "analyst"
    expires_hours: int = Field(default=72, ge=1, le=336)


class InviteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: EmailStr
    role: str
    expires_at: datetime
    used_at: Optional[datetime] = None
    created_at: datetime


class InviteCreatedOut(InviteOut):
    invite_token: str


class MFAEnrollRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class MFAConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class MFAVerifyLoginRequest(BaseModel):
    mfa_challenge_token: str = Field(min_length=10, max_length=1000)
    code: str = Field(min_length=6, max_length=16)


class MFADisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=16)


class MFARegenerateCodesRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=12)


class UserStatusUpdateRequest(BaseModel):
    is_active: bool


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    organization_id: Optional[int] = None
    user_id: Optional[int] = None
    action: str
    resource: str
    details: Optional[str] = None
    created_at: datetime


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in: Optional[int] = None
    user: Optional[UserOut] = None
    mfa_required: bool = False
    mfa_challenge_token: Optional[str] = None


class RoleUpdateRequest(BaseModel):
    role: Literal["admin", "analyst", "viewer"]


class RepositoryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=160)
    github_url: str = Field(min_length=8, max_length=500)
    github_repo_id: Optional[int] = Field(default=None, gt=0)
    github_owner_login: Optional[str] = Field(default=None, max_length=120)
    local_path: Optional[str] = Field(default=None, max_length=500)
    default_branch: str = Field(default="main", min_length=1, max_length=100)
    is_authorized: bool = False


class RepositoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    github_url: str
    github_repo_id: Optional[int] = None
    github_owner_login: Optional[str] = None
    webhook_route_id: Optional[str] = None
    local_path: Optional[str]
    default_branch: str
    is_active: bool = True
    is_authorized: bool
    webhook_active: bool
    last_scan_status: Optional[str]
    created_at: datetime


class RepoWebhookConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    github_repo_id: Optional[int] = Field(default=None, gt=0)
    github_owner_login: Optional[str] = Field(default=None, min_length=1, max_length=120)


class RepoWebhookStatusOut(BaseModel):
    repository_id: int
    webhook_active: bool
    webhook_route_id: Optional[str] = None
    webhook_path: Optional[str] = None
    github_repo_id: Optional[int] = None
    github_owner_login: Optional[str] = None
    has_previous_secret: bool = False


class RepoWebhookProvisionOut(RepoWebhookStatusOut):
    webhook_secret: str


class WebsiteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=160)
    url: str = Field(min_length=8, max_length=500)
    environment: Literal["staging", "local_lab", "production"] = "staging"
    active_scan_approved: bool = False


class WebsiteUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    url: Optional[str] = Field(default=None, min_length=8, max_length=500)
    environment: Optional[Literal["staging", "local_lab", "production"]] = None
    active_scan_approved: Optional[bool] = None
    is_active: Optional[bool] = None


class WebsiteVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verification_token: str = Field(min_length=8, max_length=120)


class WebsiteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    url: str
    normalized_hostname: Optional[str] = None
    environment: str
    verification_token: Optional[str] = None
    verification_method: Optional[str] = None
    ownership_verified: bool
    verified_at: Optional[datetime] = None
    is_active: bool = True
    active_scan_approved: bool
    last_scan_status: Optional[str]
    created_at: datetime


class ChallengeStatusOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    website_id: int
    hostname: str
    method: str
    record_name: Optional[str] = None
    challenge_url: Optional[str] = None
    status: str
    last_error: Optional[str] = None
    attempts: int
    expires_at: datetime
    consumed_at: Optional[datetime] = None
    created_at: datetime


class ChallengeProvisionOut(ChallengeStatusOut):
    expected_value: str


class ChallengeVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verification_token: str = Field(min_length=16, max_length=160)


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
    branch: Optional[str] = None
    commit_sha: Optional[str] = None
    retry_count: int = 0
    cancel_requested: bool = False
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
    commit_sha: Optional[str] = None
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


class CorrelationReviewRequest(BaseModel):
    verification_status: Literal[
        "candidate_match",
        "manually_verified",
        "rejected",
        "insufficient_evidence",
        "unverified",
    ]


class PaginatedFindingsOut(BaseModel):
    items: List[FindingOut]
    total: int
    limit: int
    offset: int


class ReportCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    file_name: str
    findings_count: int
    created_at: datetime
