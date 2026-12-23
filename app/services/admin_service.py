"""Administrative governance, ML model management, system monitoring, and audit services."""

from __future__ import annotations

import json
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import __version__
from app.config import get_settings
from app.database import ping_database
from app.exceptions import ConflictError, ESPDException, ResourceNotFoundError
from app.ml.predictor import get_spam_predictor
from app.ml.registry import load_manifest, save_manifest
from app.models.analysis import EmailAnalysis
from app.models.ml_model import ModelRegistryRecord
from app.models.system import AuditLog, ContactInquiry
from app.models.user import User
from app.schemas.admin import (
    AdminContactUpdateRequest,
    AdminDashboardResponse,
    AdminUserUpdateRequest,
    AuditLogOut,
    DomainPolicyOut,
    SystemMonitoringOut,
)
from app.schemas.analysis import EmailAnalysisSummaryOut
from app.schemas.auth import UserOut
from app.schemas.contact import ContactInquiryOut
from app.schemas.ml import ModelComparisonResponse, ModelMetricOut
from app.services.auth_service import record_audit_event
from app.services.domain_policy_service import DomainPolicyService
from app.services.risk_scorer import RISK_HIGH


_SERVER_BOOT_MONOTONIC = time.monotonic()


class AdminService:
    """Provides strictly RBAC-protected administrative inspection and governance tools."""

    @staticmethod
    def get_model_comparison(db: Session) -> ModelComparisonResponse:
        settings = get_settings()
        predictor = get_spam_predictor()
        # Prefer persisted database metrics; fall back to local manifest JSON prior to DB sync.
        records = db.scalars(
            select(ModelRegistryRecord).order_by(ModelRegistryRecord.f1_score.desc())
        ).all()

        models_out: list[ModelMetricOut] = []
        if records:
            for rec in records:
                models_out.append(
                    ModelMetricOut(
                        id=rec.id,
                        algorithm_name=rec.algorithm_name,
                        display_name=rec.display_name,
                        version_tag=rec.version_tag,
                        accuracy=rec.accuracy,
                        precision_score=rec.precision_score,
                        recall_score=rec.recall_score,
                        f1_score=rec.f1_score,
                        roc_auc=rec.roc_auc,
                        confusion_matrix=json.loads(rec.confusion_matrix_json or "[[0,0],[0,0]]"),
                        dataset_sources=json.loads(rec.dataset_sources_json or "[]"),
                        train_samples=rec.train_samples,
                        test_samples=rec.test_samples,
                        is_active=rec.is_active,
                        artifact_sha256=rec.artifact_sha256,
                        trained_at=rec.trained_at,
                    )
                )
        else:
            manifest = load_manifest(settings.model_dir_path)
            if manifest:
                for m in manifest.models:
                    models_out.append(
                        ModelMetricOut(
                            id=None,
                            algorithm_name=m.algorithm_name,
                            display_name=m.display_name,
                            version_tag=m.version_tag,
                            accuracy=m.accuracy,
                            precision_score=m.precision_score,
                            recall_score=m.recall_score,
                            f1_score=m.f1_score,
                            roc_auc=m.roc_auc,
                            confusion_matrix=m.confusion_matrix,
                            dataset_sources=m.dataset_sources,
                            train_samples=m.train_samples,
                            test_samples=m.test_samples,
                            is_active=m.is_active,
                            artifact_sha256=m.artifact_sha256,
                        )
                    )

        return ModelComparisonResponse(
            active_algorithm=predictor.active_algorithm_name,
            models_loaded=predictor.is_loaded,
            models=models_out,
        )

    @classmethod
    def get_monitoring_snapshot(cls, db: Session) -> SystemMonitoringOut:
        settings = get_settings()
        predictor = get_spam_predictor()
        db_healthy = ping_database(db)

        total_users = int(db.scalar(select(func.count(User.id))) or 0)
        active_users = int(db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0)
        total_analyses = int(db.scalar(select(func.count(EmailAnalysis.id))) or 0)
        high_risk = int(
            db.scalar(
                select(func.count(EmailAnalysis.id)).where(EmailAnalysis.risk_level == RISK_HIGH)
            )
            or 0
        )
        total_audits = int(db.scalar(select(func.count(AuditLog.id))) or 0)
        open_inquiries = int(
            db.scalar(
                select(func.count(ContactInquiry.id)).where(ContactInquiry.status == "open")
            )
            or 0
        )
        avg_ms = float(db.scalar(select(func.coalesce(func.avg(EmailAnalysis.processing_ms), 0.0))) or 0.0)

        return SystemMonitoringOut(
            app_version=__version__,
            environment=settings.APP_ENV,
            database_dialect="sqlite" if settings.is_sqlite else "postgresql",
            database_healthy=db_healthy,
            total_users=total_users,
            active_users=active_users,
            total_analyses=total_analyses,
            high_risk_analyses=high_risk,
            total_audit_logs=total_audits,
            open_inquiries=open_inquiries,
            avg_processing_ms=round(avg_ms, 2),
            active_ml_model=predictor.active_algorithm_name,
            ml_model_loaded=predictor.is_loaded,
            uptime_seconds=round(time.monotonic() - _SERVER_BOOT_MONOTONIC, 1),
        )

    @classmethod
    def get_admin_dashboard(cls, db: Session) -> AdminDashboardResponse:
        monitoring = cls.get_monitoring_snapshot(db)
        users = [
            UserOut.model_validate(u)
            for u in db.scalars(select(User).order_by(User.created_at.desc())).all()
        ]
        model_comp = cls.get_model_comparison(db)
        detections = [
            EmailAnalysisSummaryOut.model_validate(a)
            for a in db.scalars(
                select(EmailAnalysis)
                .order_by(EmailAnalysis.created_at.desc(), EmailAnalysis.id.desc())
                .limit(20)
            ).all()
        ]
        audits = [
            AuditLogOut.model_validate(log)
            for log in db.scalars(
                select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(30)
            ).all()
        ]
        inquiries = [
            ContactInquiryOut.model_validate(c)
            for c in db.scalars(
                select(ContactInquiry).order_by(ContactInquiry.created_at.desc()).limit(25)
            ).all()
        ]
        policies = [
            DomainPolicyOut.model_validate(p)
            for p in DomainPolicyService.list_policies(db)
        ]
        return AdminDashboardResponse(
            monitoring=monitoring,
            users=users,
            models=model_comp.models,
            recent_detections=detections,
            recent_audit_logs=audits,
            contact_inquiries=inquiries,
            domain_policies=policies,
        )

    @staticmethod
    def update_user(
        db: Session,
        *,
        target_user_id: int,
        payload: AdminUserUpdateRequest,
        acting_admin: User,
        ip_address: str = "unknown",
    ) -> UserOut:
        target = db.scalar(select(User).where(User.id == target_user_id))
        if target is None:
            raise ResourceNotFoundError("User account not found.")

        if target.id == acting_admin.id:
            if payload.is_active is False:
                raise ConflictError("Administrators cannot suspend their own active account.")
            if payload.role == "user":
                raise ConflictError("Administrators cannot demote their own active role.")

        # Prevent removing or deactivating the last active administrator.
        if (payload.role == "user" or payload.is_active is False) and target.role == "admin":
            other_active_admins = int(
                db.scalar(
                    select(func.count(User.id)).where(
                        User.role == "admin",
                        User.is_active.is_(True),
                        User.id != target.id,
                    )
                )
                or 0
            )
            if other_active_admins == 0:
                raise ConflictError("Cannot remove or suspend the sole remaining active administrator.")

        changes: list[str] = []
        if payload.role is not None and payload.role != target.role:
            changes.append(f"role:{target.role}->{payload.role}")
            target.role = payload.role
        if payload.is_active is not None and payload.is_active != target.is_active:
            changes.append(f"is_active:{target.is_active}->{payload.is_active}")
            target.is_active = payload.is_active

        record_audit_event(
            db,
            action="ADMIN_USER_UPDATED",
            actor_username=acting_admin.username,
            user_id=acting_admin.id,
            resource_type="user",
            resource_id=str(target.id),
            ip_address=ip_address,
            status="success",
            details=", ".join(changes) if changes else "No attribute changes applied.",
        )
        db.commit()
        db.refresh(target)
        return UserOut.model_validate(target)

    @staticmethod
    def activate_model(
        db: Session,
        *,
        algorithm_name: str,
        acting_admin: User,
        ip_address: str = "unknown",
    ) -> ModelComparisonResponse:
        settings = get_settings()
        manifest = load_manifest(settings.model_dir_path)
        if manifest is None or not any(m.algorithm_name == algorithm_name for m in manifest.models):
            raise ResourceNotFoundError(f"Trained model '{algorithm_name}' not found in manifest.")

        # Verify integrity and load the target pipeline into the singleton cache first.
        predictor = get_spam_predictor()
        if not predictor.load_or_reload(algorithm_name=algorithm_name):
            raise ESPDException("Unable to load requested ML model artifact.", status_code=500)

        for entry in manifest.models:
            entry.is_active = entry.algorithm_name == algorithm_name
        manifest.active_algorithm = algorithm_name
        save_manifest(settings.model_dir_path, manifest)

        records = db.scalars(select(ModelRegistryRecord)).all()
        for rec in records:
            rec.is_active = rec.algorithm_name == algorithm_name

        record_audit_event(
            db,
            action="ADMIN_MODEL_ACTIVATED",
            actor_username=acting_admin.username,
            user_id=acting_admin.id,
            resource_type="ml_model",
            resource_id=algorithm_name,
            ip_address=ip_address,
            status="success",
            details=f"Switched active spam model to {algorithm_name}.",
        )
        db.commit()
        return AdminService.get_model_comparison(db)

    @staticmethod
    def update_contact_status(
        db: Session,
        *,
        inquiry_id: int,
        payload: AdminContactUpdateRequest,
        acting_admin: User,
        ip_address: str = "unknown",
    ) -> ContactInquiryOut:
        inquiry = db.scalar(select(ContactInquiry).where(ContactInquiry.id == inquiry_id))
        if inquiry is None:
            raise ResourceNotFoundError("Contact inquiry not found.")
        prev_status = inquiry.status
        inquiry.status = payload.status
        record_audit_event(
            db,
            action="ADMIN_CONTACT_TRIAGED",
            actor_username=acting_admin.username,
            user_id=acting_admin.id,
            resource_type="contact_inquiry",
            resource_id=str(inquiry.id),
            ip_address=ip_address,
            status="success",
            details=f"status:{prev_status}->{payload.status}",
        )
        db.commit()
        db.refresh(inquiry)
        return ContactInquiryOut.model_validate(inquiry)
