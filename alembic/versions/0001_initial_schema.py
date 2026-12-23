"""Initial schema covering users, ML registry, email analyses, indicators, audit logs, and inquiries.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=50), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_role", "users", ["role"], unique=False)

    op.create_table(
        "model_registry",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("algorithm_name", sa.String(length=80), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("version_tag", sa.String(length=50), nullable=False),
        sa.Column("artifact_path", sa.String(length=255), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("precision_score", sa.Float(), nullable=False),
        sa.Column("recall_score", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("confusion_matrix_json", sa.Text(), nullable=False),
        sa.Column("dataset_sources_json", sa.Text(), nullable=False),
        sa.Column("train_samples", sa.Integer(), nullable=False),
        sa.Column("test_samples", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_registry_algorithm_name", "model_registry", ["algorithm_name"], unique=False)
    op.create_index("ix_model_registry_is_active", "model_registry", ["is_active"], unique=False)

    op.create_table(
        "email_analyses",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_uuid", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("model_version_id", sa.Integer(), nullable=True),
        sa.Column("source_type", sa.String(length=20), nullable=False),
        sa.Column("source_filename", sa.String(length=255), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("sender_name", sa.String(length=200), nullable=False),
        sa.Column("sender_email", sa.String(length=320), nullable=False),
        sa.Column("sender_domain", sa.String(length=255), nullable=False),
        sa.Column("reply_to_email", sa.String(length=320), nullable=False),
        sa.Column("return_path_email", sa.String(length=320), nullable=False),
        sa.Column("subject", sa.String(length=500), nullable=False),
        sa.Column("auth_spf", sa.String(length=30), nullable=False),
        sa.Column("auth_dkim", sa.String(length=30), nullable=False),
        sa.Column("auth_dmarc", sa.String(length=30), nullable=False),
        sa.Column("received_hops", sa.Integer(), nullable=False),
        sa.Column("body_excerpt", sa.Text(), nullable=False),
        sa.Column("ml_prediction", sa.String(length=30), nullable=False),
        sa.Column("ml_spam_probability", sa.Float(), nullable=False),
        sa.Column("ml_confidence", sa.Float(), nullable=False),
        sa.Column("ml_model_name", sa.String(length=80), nullable=False),
        sa.Column("top_spam_tokens_json", sa.Text(), nullable=False),
        sa.Column("phishing_score", sa.Float(), nullable=False),
        sa.Column("url_risk_score", sa.Float(), nullable=False),
        sa.Column("sender_risk_score", sa.Float(), nullable=False),
        sa.Column("attachment_risk_score", sa.Float(), nullable=False),
        sa.Column("composite_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=50), nullable=False),
        sa.Column("security_certainty", sa.String(length=40), nullable=False),
        sa.Column("certainty_note", sa.Text(), nullable=False),
        sa.Column("executive_summary", sa.Text(), nullable=False),
        sa.Column("recommendations_json", sa.Text(), nullable=False),
        sa.Column("processing_ms", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_registry.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_email_analyses_analysis_uuid", "email_analyses", ["analysis_uuid"], unique=True)
    op.create_index("ix_email_analyses_content_sha256", "email_analyses", ["content_sha256"], unique=False)
    op.create_index("ix_email_analyses_created_at", "email_analyses", ["created_at"], unique=False)
    op.create_index("ix_email_analyses_ml_prediction", "email_analyses", ["ml_prediction"], unique=False)
    op.create_index("ix_email_analyses_risk_created", "email_analyses", ["risk_level", "created_at"], unique=False)
    op.create_index("ix_email_analyses_risk_level", "email_analyses", ["risk_level"], unique=False)
    op.create_index("ix_email_analyses_user_created", "email_analyses", ["user_id", "created_at"], unique=False)
    op.create_index("ix_email_analyses_user_id", "email_analyses", ["user_id"], unique=False)

    op.create_table(
        "url_indicators",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_id", sa.Integer(), nullable=False),
        sa.Column("raw_url", sa.Text(), nullable=False),
        sa.Column("defanged_url", sa.Text(), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("registered_domain", sa.String(length=255), nullable=False),
        sa.Column("scheme", sa.String(length=20), nullable=False),
        sa.Column("is_ip_literal", sa.Boolean(), nullable=False),
        sa.Column("is_shortener", sa.Boolean(), nullable=False),
        sa.Column("is_punycode", sa.Boolean(), nullable=False),
        sa.Column("has_anchor_mismatch", sa.Boolean(), nullable=False),
        sa.Column("spoof_target_brand", sa.String(length=80), nullable=True),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("reasons_json", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["analysis_id"], ["email_analyses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_url_indicators_analysis_id", "url_indicators", ["analysis_id"], unique=False)

    op.create_table(
        "attachment_indicators",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_id", sa.Integer(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=120), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256_digest", sa.String(length=64), nullable=False),
        sa.Column("shannon_entropy", sa.Float(), nullable=False),
        sa.Column("has_double_extension", sa.Boolean(), nullable=False),
        sa.Column("is_executable_risk", sa.Boolean(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_reason", sa.String(length=500), nullable=False),
        sa.ForeignKeyConstraint(["analysis_id"], ["email_analyses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attachment_indicators_analysis_id", "attachment_indicators", ["analysis_id"], unique=False)

    op.create_table(
        "threat_signals",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_id", sa.Integer(), nullable=False),
        sa.Column("category", sa.String(length=60), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("indicator_name", sa.String(length=120), nullable=False),
        sa.Column("matched_excerpt", sa.String(length=300), nullable=False),
        sa.Column("weight", sa.Float(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["analysis_id"], ["email_analyses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_signals_analysis_id", "threat_signals", ["analysis_id"], unique=False)
    op.create_index("ix_threat_signals_category", "threat_signals", ["category"], unique=False)
    op.create_index("ix_threat_signals_severity", "threat_signals", ["severity"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("actor_username", sa.String(length=80), nullable=False),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("resource_type", sa.String(length=60), nullable=False),
        sa.Column("resource_id", sa.String(length=80), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)
    op.create_index("ix_audit_logs_user_id", "audit_logs", ["user_id"], unique=False)

    op.create_table(
        "contact_inquiries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("subject", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=50), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_contact_inquiries_created_at", "contact_inquiries", ["created_at"], unique=False)
    op.create_index("ix_contact_inquiries_status", "contact_inquiries", ["status"], unique=False)


def downgrade() -> None:
    op.drop_table("contact_inquiries")
    op.drop_table("audit_logs")
    op.drop_table("threat_signals")
    op.drop_table("attachment_indicators")
    op.drop_table("url_indicators")
    op.drop_table("email_analyses")
    op.drop_table("model_registry")
    op.drop_table("users")
