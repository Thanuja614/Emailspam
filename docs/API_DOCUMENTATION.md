# REST API Documentation (`/api/v1`)

Interactive OpenAPI/Swagger documentation is served dynamically at `/docs` and `/redoc`.

## Authentication & CSRF Rules

- **Session Authentication**: `POST /api/v1/auth/register` and `POST /api/v1/auth/login` set an `HttpOnly`, `SameSite=Lax` signed cookie (`espd_session`).
- **CSRF Protection**: Authenticated state-changing requests (`POST`, `PATCH`, `DELETE`) must supply the `X-CSRF-Token` header returned in the auth response or retrieved from `GET /api/v1/auth/csrf`.

---

## Endpoint Reference

### 1. Health, Probes & Observability (`/api/v1/health`)
- `GET /api/v1/health` — Returns application status (`healthy` / `degraded`), version, database dialect and ping check, active ML algorithm, `ml_model_loaded`, and uptime seconds.
- `GET /api/v1/health/live` — Lightweight Kubernetes process liveness probe returning `status="alive"` without external I/O dependencies.
- `GET /api/v1/health/ready` — Kubernetes readiness probe checking live database connectivity and returning HTTP `503 Service Unavailable` when the database ping fails.
- `GET /api/v1/health/metrics` — Exposes non-PII operational telemetry (`espd_db_up`, `espd_ml_model_loaded`, `espd_users_total`, `espd_analyses_total`, `espd_analyses_high_risk_total`, `espd_avg_processing_ms`) in Prometheus `0.0.4` text format.

### 2. Authentication (`/api/v1/auth`)
- `GET /api/v1/auth/csrf` — Returns `{ "csrf_token": "..." }` bound to the caller's session nonce.
- `POST /api/v1/auth/register` (201 Created) — Validates username, email, full name, and Argon2id password policy (`username`, `email`, `full_name`, `password`). Returns user profile + `csrf_token` + sets session cookie.
- `POST /api/v1/auth/login` (200 OK) — Accepts `{ "identifier": "<username_or_email>", "password": "..." }`. Enforces brute-force lockout after 5 failures.
- `POST /api/v1/auth/logout` (200 OK, CSRF required) — Clears session cookie and writes `LOGOUT` audit entry.
- `GET /api/v1/auth/me` (200 OK, Auth required) — Returns current authenticated user DTO.

### 3. Email Threat Analysis (`/api/v1/analysis`)
- `POST /api/v1/analysis/text` (201 Created, Auth + CSRF required)
  - Body: `{ "raw_email": "...", "subject": "optional", "sender": "optional" }`
  - Returns full `EmailAnalysisDetailOut` including `analysis_uuid`, `composite_risk_score`, `risk_level`, `ml_prediction`, `ml_spam_probability`, `ml_confidence`, `security_certainty`, `certainty_note`, `top_spam_tokens`, `urls` (defanged), `attachments` (metadata only), `signals`, and `recommendations`.
- `POST /api/v1/analysis/eml` (201 Created, Auth + CSRF required)
  - Multipart form field: `file` (`.eml`, <= 5 MB, validated against disguised binary signatures and MIME depth).
  - Returns full `EmailAnalysisDetailOut`.
- `POST /api/v1/analysis/batch` (201 Created, Auth + CSRF required)
  - Multipart form field: `files` (1 to 10 `.eml` files per batch). Validates and analyzes each file independently, isolating invalid uploads without failing valid items.
  - Returns `BatchEmlAnalyzeResponse` with per-file statuses and risk counts.
- `GET /api/v1/analysis/{analysis_uuid}` (200 OK, Auth required)
  - Returns complete persisted analysis for owner or administrator (`403` for other users, `404` if absent).

### 4. Dashboard Telemetry (`/api/v1/dashboard`)
- `GET /api/v1/dashboard/summary?days=14` (200 OK, Auth required)
  - Returns user-scoped `kpis`, `risk_distribution`, `daily_trend`, `top_threat_categories`, and `recent_analyses`.

### 5. Reports & History (`/api/v1/reports`)
- `GET /api/v1/reports?page=1&page_size=15&risk_level=&ml_prediction=&source_type=&query=` (200 OK, Auth required)
  - Paginated, filtered list of owned email analyses.
- `GET /api/v1/reports/{analysis_uuid}` (200 OK, Auth required) — Single detailed forensic report.
- `GET /api/v1/reports/export/csv` (200 OK, Auth required) — Streams RFC 4180 CSV with formula-injection neutralization (`Content-Disposition: attachment`).
- `GET /api/v1/reports/{analysis_uuid}/export/json` (200 OK, Auth required) — Downloads full JSON forensic evidence bundle.
- `GET /api/v1/reports/{analysis_uuid}/export/markdown` (200 OK, Auth required) — Downloads standalone defanged Markdown incident report.
- `GET /api/v1/reports/{analysis_uuid}/export/siem` (200 OK, Auth required) — Downloads SIEM alert JSON bundle including single-line CEF syslog output (`CEF:0|SentinelMail|...`).
- `DELETE /api/v1/reports/{analysis_uuid}` (200 OK, Auth + CSRF required) — Deletes owned analysis and cascades child indicators.

### 6. Machine Learning Metrics (`/api/v1/ml`)
- `GET /api/v1/ml/models` (200 OK, Auth required) — Returns `active_algorithm`, `models_loaded`, and holdout evaluation metrics + confusion matrices for Naive Bayes, Logistic Regression, and Random Forest.

### 7. Public Contact (`/api/v1/contact`)
- `POST /api/v1/contact` (201 Created, Rate limited) — Submits `{ "name", "email", "subject", "category", "message" }` for admin triage.

### 8. Administration (`/api/v1/admin` — Admin Role Required)
- `GET /api/v1/admin/overview` — Returns system monitoring snapshot, users, ML models, recent detections, audit logs, and contact inquiries.
- `GET /api/v1/admin/monitoring` — Returns runtime health, DB metrics, average latency, and ML readiness.
- `PATCH /api/v1/admin/users/{user_id}` (CSRF required) — Updates `role` (`user`/`admin`) or `is_active` with self-lockout and last-admin protection.
- `POST /api/v1/admin/models/activate` (CSRF required) — Verifies SHA-256 artifact checksum and hot-swaps active ML classifier.
- `PATCH /api/v1/admin/contacts/{inquiry_id}` (CSRF required) — Transitions contact inquiry status (`open`, `in_review`, `resolved`).

## Error Format
All errors return consistent JSON without stack traces:
```json
{
  "detail": "Human-readable error description.",
  "error_code": "machine_readable_code"
}
```
Standard HTTP status codes: `400`, `401`, `403`, `404`, `409`, `413`, `422`, `429`, `500`.
