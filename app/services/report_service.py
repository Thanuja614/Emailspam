"""Analysis history querying, single report assembly, CSV formula-safe export, and deletion."""

from __future__ import annotations

import csv
import io
import math

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.exceptions import AuthorizationError, ResourceNotFoundError
from app.models.analysis import EmailAnalysis
from app.models.user import User
from app.schemas.analysis import EmailAnalysisDetailOut, EmailAnalysisSummaryOut
from app.schemas.report import PaginatedHistoryResponse, ReportFilterParams
from app.security.sanitizer import escape_like_wildcards, sanitize_csv_cell
from app.services.analysis_orchestrator import analysis_orm_to_detail
from app.services.auth_service import record_audit_event


class ReportService:
    """Handles history pagination, ownership validation, CSV/JSON report export, and deletions."""

    @staticmethod
    def _build_filter_conditions(
        filters: ReportFilterParams,
        *,
        user: User,
        include_all_users: bool = False,
    ) -> list[object]:
        conditions: list[object] = []
        if not include_all_users:
            conditions.append(EmailAnalysis.user_id == user.id)
        if filters.risk_level:
            conditions.append(EmailAnalysis.risk_level == filters.risk_level)
        if filters.ml_prediction:
            conditions.append(EmailAnalysis.ml_prediction == filters.ml_prediction)
        if filters.source_type:
            conditions.append(EmailAnalysis.source_type == filters.source_type)
        if filters.query and filters.query.strip():
            # Escape LIKE wildcards so literal '%' or '_' characters cannot broaden search scope.
            escaped = escape_like_wildcards(filters.query.strip())
            pattern = f"%{escaped}%"
            conditions.append(
                or_(
                    EmailAnalysis.subject.ilike(pattern, escape="\\"),
                    EmailAnalysis.sender_email.ilike(pattern, escape="\\"),
                    EmailAnalysis.sender_domain.ilike(pattern, escape="\\"),
                )
            )
        return conditions

    @classmethod
    def list_history(
        cls,
        db: Session,
        *,
        user: User,
        filters: ReportFilterParams,
        include_all_users: bool = False,
    ) -> PaginatedHistoryResponse:
        conditions = cls._build_filter_conditions(
            filters, user=user, include_all_users=include_all_users
        )
        total = int(
            db.scalar(select(func.count(EmailAnalysis.id)).where(*conditions)) or 0
        )
        total_pages = max(1, math.ceil(total / filters.page_size)) if total else 1
        # Clamp out-of-range page numbers gracefully to the last valid page.
        safe_page = min(filters.page, total_pages)
        offset = (safe_page - 1) * filters.page_size

        rows = db.scalars(
            select(EmailAnalysis)
            .where(*conditions)
            .order_by(EmailAnalysis.created_at.desc(), EmailAnalysis.id.desc())
            .offset(offset)
            .limit(filters.page_size)
        ).all()

        return PaginatedHistoryResponse(
            items=[EmailAnalysisSummaryOut.model_validate(item) for item in rows],
            total=total,
            page=safe_page,
            page_size=filters.page_size,
            total_pages=total_pages,
        )

    @staticmethod
    def get_analysis_detail(
        db: Session,
        *,
        analysis_uuid: str,
        user: User,
    ) -> EmailAnalysisDetailOut:
        record = db.scalar(
            select(EmailAnalysis)
            .options(
                selectinload(EmailAnalysis.urls),
                selectinload(EmailAnalysis.attachments),
                selectinload(EmailAnalysis.signals),
            )
            .where(EmailAnalysis.analysis_uuid == analysis_uuid)
        )
        if record is None:
            raise ResourceNotFoundError("Requested email analysis report was not found.")
        if record.user_id != user.id and not user.is_admin:
            raise AuthorizationError("You do not have permission to view this analysis report.")
        return analysis_orm_to_detail(record)

    @staticmethod
    def get_latest_for_user(db: Session, *, user: User) -> EmailAnalysisDetailOut | None:
        record = db.scalar(
            select(EmailAnalysis)
            .options(
                selectinload(EmailAnalysis.urls),
                selectinload(EmailAnalysis.attachments),
                selectinload(EmailAnalysis.signals),
            )
            .where(EmailAnalysis.user_id == user.id)
            .order_by(EmailAnalysis.created_at.desc(), EmailAnalysis.id.desc())
            .limit(1)
        )
        return analysis_orm_to_detail(record) if record else None

    @classmethod
    def export_csv(
        cls,
        db: Session,
        *,
        user: User,
        filters: ReportFilterParams,
        analysis_uuid: str | None = None,
        ip_address: str = "unknown",
    ) -> str:
        """Export filtered history or a single report as RFC 4180 CSV with formula injection defense."""
        if analysis_uuid:
            detail = cls.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=user)
            rows_data = [detail]
            audit_id = analysis_uuid
        else:
            conditions = cls._build_filter_conditions(filters, user=user, include_all_users=False)
            records = db.scalars(
                select(EmailAnalysis)
                .options(
                    selectinload(EmailAnalysis.urls),
                    selectinload(EmailAnalysis.attachments),
                    selectinload(EmailAnalysis.signals),
                )
                .where(*conditions)
                .order_by(EmailAnalysis.created_at.desc(), EmailAnalysis.id.desc())
                .limit(2000)
            ).all()
            rows_data = [analysis_orm_to_detail(rec) for rec in records]
            audit_id = f"batch:{len(rows_data)}"

        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
        writer.writerow(
            [
                "Analysis UUID",
                "Timestamp (UTC)",
                "Source Type",
                "Sender Email",
                "Sender Domain",
                "Subject",
                "SPF",
                "DKIM",
                "DMARC",
                "ML Model",
                "ML Prediction",
                "ML Spam Probability (%)",
                "ML Confidence (%)",
                "Phishing Score",
                "URL Risk Score",
                "Attachment Risk Score",
                "Composite Risk Score",
                "Risk Level",
                "Security Certainty",
                "URL Count",
                "Attachment Count",
                "Signal Count",
                "Executive Summary",
            ]
        )

        for item in rows_data:
            writer.writerow(
                [
                    sanitize_csv_cell(item.analysis_uuid),
                    sanitize_csv_cell(item.created_at.isoformat()),
                    sanitize_csv_cell(item.source_type),
                    sanitize_csv_cell(item.sender_email),
                    sanitize_csv_cell(item.sender_domain),
                    sanitize_csv_cell(item.subject),
                    sanitize_csv_cell(item.auth_spf),
                    sanitize_csv_cell(item.auth_dkim),
                    sanitize_csv_cell(item.auth_dmarc),
                    sanitize_csv_cell(item.ml_model_name),
                    sanitize_csv_cell(item.ml_prediction),
                    f"{item.ml_spam_probability * 100:.1f}",
                    f"{item.ml_confidence:.1f}",
                    f"{item.phishing_score:.1f}",
                    f"{item.url_risk_score:.1f}",
                    f"{item.attachment_risk_score:.1f}",
                    f"{item.composite_risk_score:.1f}",
                    sanitize_csv_cell(item.risk_level),
                    sanitize_csv_cell(item.security_certainty),
                    str(len(item.urls)),
                    str(len(item.attachments)),
                    str(len(item.signals)),
                    sanitize_csv_cell(item.executive_summary),
                ]
            )

        record_audit_event(
            db,
            action="REPORT_EXPORTED_CSV",
            actor_username=user.username,
            user_id=user.id,
            resource_type="report",
            resource_id=audit_id,
            ip_address=ip_address,
            status="success",
            details=f"Exported {len(rows_data)} analysis record(s) to CSV.",
        )
        db.commit()
        return buf.getvalue()

    @classmethod
    def export_markdown(
        cls,
        db: Session,
        *,
        analysis_uuid: str,
        user: User,
        ip_address: str = "unknown",
    ) -> str:
        """Render a standalone, defanged Markdown forensic incident report."""
        detail = cls.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=user)

        def _md_inline(val: str) -> str:
            return str(val).replace("`", "'").replace("\r", " ").replace("\n", " ").strip()

        lines = [
            f"# SentinelMail Forensic Email Report — `{detail.analysis_uuid}`",
            "",
            f"- **Risk Verdict**: **{detail.risk_level}** (`{detail.composite_risk_score:.1f} / 100`)",
            f"- **Timestamp (UTC)**: `{detail.created_at.isoformat()}`",
            f"- **Source**: `{detail.source_type}`" + (f" (`{_md_inline(detail.source_filename)}`)" if detail.source_filename else ""),
            f"- **Content SHA-256**: `{detail.content_sha256}`",
            f"- **Subject**: {_md_inline(detail.subject)}",
            f"- **From**: `{_md_inline(detail.sender_email or 'unknown')}` (Reply-To: `{_md_inline(detail.reply_to_email or 'none')}`)",
            f"- **Authentication Headers**: `SPF={detail.auth_spf}` | `DKIM={detail.auth_dkim}` | `DMARC={detail.auth_dmarc}`",
            "",
            "## Classification & Certainty",
            "",
            f"- **ML Prediction ({detail.ml_model_name})**: `{detail.ml_prediction}` (`{detail.ml_spam_probability * 100:.1f}%` spam probability)",
            f"- **Statistical Model Confidence**: `{detail.ml_confidence:.1f}%`",
            f"- **Security Certainty**: **{detail.security_certainty}**",
            f"- **Certainty Note**: {_md_inline(detail.certainty_note)}",
            f"- **Summary**: {_md_inline(detail.executive_summary)}",
            "",
            "## Triggered Threat Signals",
            "",
        ]
        if detail.signals:
            for sig in detail.signals:
                lines.append(
                    f"- **[{sig.severity.upper()}] `{sig.indicator_name}`**: {_md_inline(sig.explanation)} "
                    f"(Evidence: `{_md_inline(sig.matched_excerpt)}`)"
                )
        else:
            lines.append("- None detected.")

        lines.extend(["", "## Extracted URLs (Defanged)", ""])
        if detail.urls:
            for u in detail.urls:
                lines.append(f"- `{u.defanged_url}` — Risk `{u.risk_score:.0f}/100` ({_md_inline('; '.join(u.reasons))})")
        else:
            lines.append("- None extracted.")

        lines.extend(["", "## Attachment Metadata (Never Executed)", ""])
        if detail.attachments:
            for att in detail.attachments:
                lines.append(
                    f"- `{_md_inline(att.filename)}` (`{att.size_bytes}` B, entropy `{att.shannon_entropy:.2f}`, "
                    f"SHA-256 `{att.sha256_digest[:16]}...`) — Risk `{att.risk_score:.0f}/100`: {_md_inline(att.risk_reason)}"
                )
        else:
            lines.append("- No MIME attachments.")

        lines.extend(["", "## Recommended Actions", ""])
        for rec in detail.recommendations:
            lines.append(f"- {_md_inline(rec)}")

        record_audit_event(
            db,
            action="REPORT_EXPORTED_MARKDOWN",
            actor_username=user.username,
            user_id=user.id,
            resource_type="report",
            resource_id=analysis_uuid,
            ip_address=ip_address,
            status="success",
            details="Exported standalone Markdown incident report.",
        )
        db.commit()
        return "\n".join(lines) + "\n"

    @staticmethod
    def delete_analysis(
        db: Session,
        *,
        analysis_uuid: str,
        user: User,
        ip_address: str = "unknown",
    ) -> None:
        record = db.scalar(
            select(EmailAnalysis).where(EmailAnalysis.analysis_uuid == analysis_uuid)
        )
        if record is None:
            raise ResourceNotFoundError("Analysis record not found.")
        if record.user_id != user.id and not user.is_admin:
            raise AuthorizationError("You do not have permission to delete this analysis.")

        subject_preview = record.subject[:80]
        db.delete(record)
        record_audit_event(
            db,
            action="ANALYSIS_DELETED",
            actor_username=user.username,
            user_id=user.id,
            resource_type="email_analysis",
            resource_id=analysis_uuid,
            ip_address=ip_address,
            status="success",
            details=f"Deleted analysis '{subject_preview}'.",
        )
        db.commit()
