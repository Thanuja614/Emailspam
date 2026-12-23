"""Static standalone URL intelligence endpoint (redirect unpacking, DWORD IP, typosquat & homoglyph)."""

from __future__ import annotations

from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    enforce_analysis_rate_limit,
    get_client_ip,
    get_current_auth,
    verify_api_csrf,
)
from app.database import get_db
from app.forensics.homoglyph_detector import inspect_domain_homoglyphs
from app.forensics.models import HomoglyphFinding
from app.intelligence.models import ObfuscatedUriResult, RedirectChainResult, TyposquatMatchResult
from app.intelligence.obfuscated_uri import inspect_obfuscated_uri
from app.intelligence.redirect_unpacker import unpack_redirect_chain
from app.intelligence.typosquat_scorer import evaluate_typosquat_similarity
from app.services.auth_service import record_audit_event
from app.services.url_analyzer import UrlAnalyzerService


router = APIRouter(prefix="/threat-intel", tags=["URL Threat Intelligence"])


class UrlInspectRequest(BaseModel):
    """Untrusted URL string submitted for static non-network forensic inspection."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str = Field(min_length=4, max_length=2048)


class UrlInspectResponse(BaseModel):
    """Unified static URL forensic report combining de-obfuscation, typosquatting, and heuristics."""

    redirects: RedirectChainResult
    obfuscated_uri: ObfuscatedUriResult
    typosquat: TyposquatMatchResult | None = None
    homoglyph: HomoglyphFinding | None = None
    static_url_risk: float = Field(ge=0.0, le=100.0)
    heuristic_reasons: list[str] = Field(default_factory=list)


@router.post(
    "/inspect-url",
    response_model=UrlInspectResponse,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Perform offline static inspection on a suspicious URL string",
)
def inspect_suspicious_url(
    payload: UrlInspectRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> UrlInspectResponse:
    redirects = unpack_redirect_chain(payload.url)
    obfuscated = inspect_obfuscated_uri(payload.url)

    parsed_final = urlparse(redirects.defanged_final_url.replace("[.]", "."))
    host = (parsed_final.hostname or urlparse(payload.url).hostname or "").strip().lower()
    typosquat = evaluate_typosquat_similarity(host) if host else None
    homoglyph = inspect_domain_homoglyphs(host) if host else None

    url_assessment = UrlAnalyzerService().analyze_email_urls(payload.url, "")
    heuristic_reasons: list[str] = []
    if url_assessment.urls:
        heuristic_reasons = url_assessment.urls[0].reasons

    score = url_assessment.aggregate_url_risk
    if obfuscated.is_obfuscated_ip or obfuscated.is_scriptable_scheme:
        score = max(score, 85.0)
    if redirects.used_base64_parameter or redirects.redirect_hops >= 2:
        score = max(score, 72.0)
    if typosquat and typosquat.is_typosquat_suspect:
        score = max(score, 75.0)
    if homoglyph and homoglyph.severity == "critical":
        score = max(score, 90.0)

    record_audit_event(
        db,
        action="URL_STATIC_INSPECTED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="url_intel",
        resource_id=host[:80] or "uri",
        ip_address=get_client_ip(request),
        status="success",
        details=f"Inspected URL statically (risk={score:.1f}).",
    )
    db.commit()

    return UrlInspectResponse(
        redirects=redirects,
        obfuscated_uri=obfuscated,
        typosquat=typosquat,
        homoglyph=homoglyph,
        static_url_risk=round(min(100.0, score), 1),
        heuristic_reasons=heuristic_reasons,
    )
