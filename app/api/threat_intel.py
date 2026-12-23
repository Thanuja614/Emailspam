"""Threat intelligence IOC feed and STIX 2.1 export API router."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth
from app.database import get_db
from app.playbooks import IncidentPlaybook, generate_incident_playbook, generate_yara_rule
from app.schemas.threat_intel import ThreatIntelFeedOut
from app.security.sanitizer import sanitize_filename
from app.services.auth_service import record_audit_event
from app.services.ioc_extractor import extract_threat_intel_feed
from app.services.report_service import ReportService
from app.services.stix_exporter import build_stix_bundle


router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


@router.get(
    "/{analysis_uuid}/iocs",
    response_model=ThreatIntelFeedOut,
    summary="Extract deduplicated IOCs and MITRE ATT&CK tags for an analyzed email",
)
def get_analysis_iocs(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ThreatIntelFeedOut:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    feed = extract_threat_intel_feed(detail)
    record_audit_event(
        db,
        action="IOC_FEED_VIEWED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details=f"Extracted {feed.total_iocs} IOC(s).",
    )
    db.commit()
    return feed


@router.get(
    "/{analysis_uuid}/stix",
    summary="Export an analyzed email report as a STIX 2.1 JSON bundle",
)
def export_analysis_stix_bundle(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    bundle = build_stix_bundle(detail)
    record_audit_event(
        db,
        action="STIX_BUNDLE_EXPORTED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details=f"Exported STIX 2.1 bundle ({len(bundle.objects)} objects).",
    )
    db.commit()
    safe_prefix = sanitize_filename(analysis_uuid[:8], fallback="report")
    payload = json.dumps(bundle.model_dump(mode="json", exclude_none=True), indent=2)
    return Response(
        content=payload,
        media_type="application/stix+json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_{safe_prefix}.stix.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/{analysis_uuid}/playbook",
    response_model=IncidentPlaybook,
    summary="Generate prioritized SOC incident containment playbook for an analyzed email",
)
def get_analysis_playbook(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> IncidentPlaybook:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    playbook = generate_incident_playbook(detail)
    record_audit_event(
        db,
        action="PLAYBOOK_GENERATED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details=f"Generated {len(playbook.steps)} response playbook steps.",
    )
    db.commit()
    return playbook


@router.get(
    "/{analysis_uuid}/yara",
    summary="Download synthesized YARA hunting rule for an analyzed email",
)
def export_analysis_yara(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    yara_rule = generate_yara_rule(detail)
    record_audit_event(
        db,
        action="YARA_RULE_EXPORTED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details="Synthesized offline YARA rule.",
    )
    db.commit()
    safe_prefix = sanitize_filename(analysis_uuid[:8], fallback="report")
    return Response(
        content=yara_rule,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_{safe_prefix}.yar"',
            "X-Content-Type-Options": "nosniff",
        },
    )
