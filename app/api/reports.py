"""Analysis history, detailed reports, CSV/JSON export, and deletion endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth, verify_api_csrf
from app.database import get_db
from app.schemas.analysis import EmailAnalysisDetailOut
from app.schemas.report import PaginatedHistoryResponse, ReportDigestResponse, ReportFilterParams
from app.services.auth_service import record_audit_event
from app.services.report_service import ReportService
from app.services.siem_formatter import format_siem_alert_bundle


router = APIRouter(prefix="/reports", tags=["Reports & History"])


@router.get("", response_model=PaginatedHistoryResponse, summary="List paginated and filtered analysis history")
def list_reports(
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=15, ge=1, le=100),
    risk_level: str | None = Query(default=None),
    ml_prediction: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    query: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> PaginatedHistoryResponse:
    filters = ReportFilterParams(
        page=page,
        page_size=page_size,
        risk_level=risk_level or None,
        ml_prediction=ml_prediction or None,
        source_type=source_type or None,
        query=query or None,
    )
    return ReportService.list_history(db, user=ctx.user, filters=filters)


@router.get("/export/csv", summary="Export filtered analyses or single report as safe RFC 4180 CSV")
def export_reports_csv(
    request: Request,
    risk_level: str | None = Query(default=None),
    ml_prediction: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    query: str | None = Query(default=None, max_length=120),
    analysis_uuid: str | None = Query(default=None),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    filters = ReportFilterParams(
        risk_level=risk_level or None,
        ml_prediction=ml_prediction or None,
        source_type=source_type or None,
        query=query or None,
    )
    csv_body = ReportService.export_csv(
        db,
        user=ctx.user,
        filters=filters,
        analysis_uuid=analysis_uuid,
        ip_address=get_client_ip(request),
    )
    filename = f"sentinelmail_report_{analysis_uuid[:8]}.csv" if analysis_uuid else "sentinelmail_analysis_history.csv"
    # Force attachment download and nosniff so browsers never execute CSV content as HTML/JS.
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/digest",
    response_model=ReportDigestResponse,
    summary="Summarize user-scoped threat trends, risk breakdown, and top sender domains",
)
def get_reports_digest(
    days: int = Query(default=30, ge=1, le=365),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ReportDigestResponse:
    return ReportService.build_digest(db, user=ctx.user, days=days)


@router.get("/{analysis_uuid}", response_model=EmailAnalysisDetailOut, summary="Get single analysis report")
def get_report(
    analysis_uuid: str,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> EmailAnalysisDetailOut:
    return ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)


@router.get("/{analysis_uuid}/export/json", summary="Export single analysis evidence bundle as JSON")
def export_report_json(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    record_audit_event(
        db,
        action="REPORT_EXPORTED_JSON",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="report",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details="Exported forensic JSON bundle.",
    )
    db.commit()
    payload = json.dumps(detail.model_dump(mode="json"), indent=2)
    return Response(
        content=payload,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_report_{analysis_uuid[:8]}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{analysis_uuid}/export/markdown", summary="Export single analysis forensic report as Markdown")
def export_report_markdown(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    md_body = ReportService.export_markdown(
        db,
        analysis_uuid=analysis_uuid,
        user=ctx.user,
        ip_address=get_client_ip(request),
    )
    return Response(
        content=md_body,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_report_{analysis_uuid[:8]}.md"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{analysis_uuid}/export/siem", summary="Export single analysis as SIEM ECS/CEF alert payload")
def export_report_siem(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    siem_bundle = format_siem_alert_bundle(detail)
    record_audit_event(
        db,
        action="REPORT_EXPORTED_SIEM",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="report",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details="Exported SIEM CEF/ECS alert bundle.",
    )
    db.commit()
    return Response(
        content=json.dumps(siem_bundle, indent=2),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelmail_siem_{analysis_uuid[:8]}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete(
    "/{analysis_uuid}",
    dependencies=[Depends(verify_api_csrf)],
    summary="Delete an owned email analysis record",
)
def delete_report(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    ReportService.delete_analysis(
        db,
        analysis_uuid=analysis_uuid,
        user=ctx.user,
        ip_address=get_client_ip(request),
    )
    return {"message": "Analysis record deleted."}
