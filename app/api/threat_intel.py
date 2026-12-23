"""Threat intelligence IOC feed and STIX 2.1 export API router."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth
from app.database import get_db
from app.exporters import format_slack_alert_card, generate_sarif_report, generate_sigma_yaml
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


@router.get(
    "/{analysis_uuid}/sigma",
    summary="Download Sigma YAML detection rule for an analyzed email",
)
def export_analysis_sigma(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    sigma_yml = generate_sigma_yaml(detail)
    record_audit_event(
        db,
        action="SIGMA_RULE_EXPORTED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details="Synthesized Sigma YAML email detection rule.",
    )
    db.commit()
    safe_prefix = sanitize_filename(analysis_uuid[:8], fallback="report")
    return Response(
        content=sigma_yml,
        media_type="application/x-yaml; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_{safe_prefix}.sigma.yml"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/{analysis_uuid}/sarif",
    summary="Export analysis threat findings as an OASIS SARIF 2.1.0 JSON report",
)
def export_analysis_sarif(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    sarif_doc = generate_sarif_report(detail)
    record_audit_event(
        db,
        action="SARIF_EXPORTED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="threat_intel",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details="Exported OASIS SARIF 2.1.0 findings report.",
    )
    db.commit()
    safe_prefix = sanitize_filename(analysis_uuid[:8], fallback="report")
    return Response(
        content=json.dumps(sarif_doc, indent=2),
        media_type="application/sarif+json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_{safe_prefix}.sarif.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/{analysis_uuid}/chatops",
    summary="Render a defanged Slack/Teams Block-Kit alert card payload",
)
def export_analysis_chatops(
    analysis_uuid: str,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    return format_slack_alert_card(detail)
