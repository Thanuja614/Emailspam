"""Versioned /api/v1 REST router aggregation."""

from fastapi import APIRouter

from app.api.admin import router as admin_router
from app.api.analysis import router as analysis_router
from app.api.analyzers import router as analyzers_router
from app.api.auth import router as auth_router
from app.api.contact import router as contact_router
from app.api.dashboard import router as dashboard_router
from app.api.forensics import router as forensics_router
from app.api.health import router as health_router
from app.api.ml import router as ml_router
from app.api.ml_diagnostics import router as ml_diagnostics_router
from app.api.reports import router as reports_router
from app.api.threat_intel import router as threat_intel_router
from app.api.url_intel import router as url_intel_router


api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(analysis_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(url_intel_router)
api_v1_router.include_router(threat_intel_router)
api_v1_router.include_router(forensics_router)
api_v1_router.include_router(analyzers_router)
api_v1_router.include_router(ml_router)
api_v1_router.include_router(ml_diagnostics_router)
api_v1_router.include_router(admin_router)
api_v1_router.include_router(contact_router)
