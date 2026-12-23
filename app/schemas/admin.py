"""Pydantic schemas for admin governance, monitoring, audit logs, and triage."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.analysis import EmailAnalysisSummaryOut
from app.schemas.auth import UserOut
from app.schemas.contact import ContactInquiryOut
from app.schemas.ml import ModelMetricOut


class AdminUserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "admin"] | None = None
    is_active: bool | None = None


class AdminModelActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm_name: str = Field(min_length=2, max_length=80)


class AdminContactUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "in_review", "resolved"]


class DomainPolicyUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    domain: str = Field(min_length=3, max_length=253)
    policy_type: Literal["allow", "block"]
    notes: str = Field(default="", max_length=300)


class DomainPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    policy_type: str
    notes: str
    created_by: str
    created_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    actor_username: str
    action: str
    resource_type: str
    resource_id: str
    ip_address: str
    status: str
    details: str
    created_at: datetime


class SystemMonitoringOut(BaseModel):
    app_version: str
    environment: str
    database_dialect: str
    database_healthy: bool
    total_users: int
    active_users: int
    total_analyses: int
    high_risk_analyses: int
    total_audit_logs: int
    open_inquiries: int
    avg_processing_ms: float
    active_ml_model: str
    ml_model_loaded: bool
    uptime_seconds: float


class AdminDashboardResponse(BaseModel):
    monitoring: SystemMonitoringOut
    users: list[UserOut]
    models: list[ModelMetricOut]
    recent_detections: list[EmailAnalysisSummaryOut]
    recent_audit_logs: list[AuditLogOut]
    contact_inquiries: list[ContactInquiryOut]
    domain_policies: list[DomainPolicyOut] = Field(default_factory=list)
