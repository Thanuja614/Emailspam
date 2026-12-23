# Database Schema Design

The database layer uses **SQLAlchemy 2.0 ORM** and is tested against **SQLite** (local development) and designed with standard SQL types/constraints for **PostgreSQL** compatibility in production.

## Entity-Relationship Overview

```mermaid
erDiagram
    USERS ||--o{ EMAIL_ANALYSES : owns
    USERS ||--o{ AUDIT_LOGS : triggers
    USERS ||--o{ CONTACT_INQUIRIES : optionally_submits
    EMAIL_ANALYSES ||--o{ URL_INDICATORS : contains
    EMAIL_ANALYSES ||--o{ ATTACHMENT_INDICATORS : contains
    EMAIL_ANALYSES ||--o{ THREAT_SIGNALS : triggers
    MODEL_REGISTRY ||--o{ EMAIL_ANALYSES : evaluated_with

    USERS {
        int id PK
        string username UK
        string email UK
        string full_name
        string password_hash
        string role
        bool is_active
        int failed_login_attempts
        datetime locked_until
        datetime last_login_at
        datetime created_at
        datetime updated_at
    }

    EMAIL_ANALYSES {
        int id PK
        string analysis_uuid UK
        int user_id FK
        int model_version_id FK
        string source_type
        string source_filename
        string content_sha256
        string sender_name
        string sender_email
        string sender_domain
        string reply_to_email
        string return_path_email
        string subject
        string auth_spf
        string auth_dkim
        string auth_dmarc
        text body_excerpt
        string ml_prediction
        float ml_spam_probability
        float ml_confidence
        string ml_model_name
        text top_spam_tokens_json
        float phishing_score
        float url_risk_score
        float sender_risk_score
        float attachment_risk_score
        float composite_risk_score
        string risk_level
        string security_certainty
        text certainty_note
        text executive_summary
        float processing_ms
        datetime created_at
    }

    URL_INDICATORS {
        int id PK
        int analysis_id FK
        text raw_url
        string domain
        string registered_domain
        string scheme
        bool is_ip_literal
        bool is_shortener
        bool is_punycode
        bool has_anchor_mismatch
        string spoof_target_brand
        float risk_score
        text reasons_json
    }

    ATTACHMENT_INDICATORS {
        int id PK
        int analysis_id FK
        string filename
        string content_type
        int size_bytes
        string sha256_digest
        float shannon_entropy
        bool has_double_extension
        bool is_executable_risk
        float risk_score
        string risk_reason
    }

    THREAT_SIGNALS {
        int id PK
        int analysis_id FK
        string category
        string severity
        string indicator_name
        string matched_excerpt
        float weight
        text explanation
    }

    MODEL_REGISTRY {
        int id PK
        string algorithm_name
        string version_tag
        string artifact_path
        string artifact_sha256
        float accuracy
        float precision_score
        float recall_score
        float f1_score
        float roc_auc
        text confusion_matrix_json
        int train_samples
        int test_samples
        bool is_active
        datetime trained_at
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        string actor_username
        string action
        string resource_type
        string resource_id
        string ip_address
        string status
        text details
        datetime created_at
    }

    CONTACT_INQUIRIES {
        int id PK
        int user_id FK
        string name
        string email
        string subject
        string category
        text message
        string status
        datetime created_at
    }
```

## Portability & Indexing Notes
- **Foreign Keys**: Explicit `ON DELETE CASCADE` on child indicator tables (`url_indicators`, `attachment_indicators`, `threat_signals`) so deleting an analysis cleans up all evidence artifacts cleanly.
- **Indexes**: Indexed on `users.email`, `users.username`, `email_analyses.analysis_uuid`, `email_analyses.user_id`, `email_analyses.risk_level`, `email_analyses.created_at`, and `audit_logs.created_at`.
- **SQLite Pragmas**: `PRAGMA foreign_keys=ON` enabled automatically on SQLite connections in `app/database.py`.
- **PostgreSQL Readiness**: Avoids SQLite-only types, uses `DateTime(timezone=True)`, `Text`, `Float`, `Boolean`, and `Integer` identity primary keys.
