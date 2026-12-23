"""ORM model package exports ensuring SQLAlchemy registers all tables on import."""

from app.models.analysis import AttachmentIndicator, EmailAnalysis, ThreatSignal, UrlIndicator
from app.models.ml_model import ModelRegistryRecord
from app.models.system import AuditLog, ContactInquiry, DomainPolicy
from app.models.user import User

__all__ = [
    "AttachmentIndicator",
    "AuditLog",
    "ContactInquiry",
    "DomainPolicy",
    "EmailAnalysis",
    "ModelRegistryRecord",
    "ThreatSignal",
    "UrlIndicator",
    "User",
]
