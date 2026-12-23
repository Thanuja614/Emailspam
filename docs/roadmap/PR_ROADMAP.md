# 200-Task Pull Request Roadmap

This document defines **200 distinct, legitimate Pull Request tasks** across all **20 development stages** of the `email-spam-phishing-detector` repository.

> **GitHub Integrity Notice**: Per project governance, a PR is marked `Merged on GitHub` **only** when reviewed and merged on a remote GitHub repository. Until remote GitHub authorization is configured and branches are pushed/reviewed/merged, PRs are tracked transparently as `Pending GitHub PR` (or `Implemented Locally — Awaiting GitHub PR` after local commit verification).

---

## Stage 1: Project Initialization (`PR-001` – `PR-010`)

- **PR-001**: `Initialize repository structure and MIT license`
  - **Issue / Task**: `ISSUE-001` / `TASK-001` | **Branch**: `chore/task-001-repo-init` | **Status**: `Pending GitHub PR`
  - **Description**: Establish modular directory hierarchy (`app/`, `tests/`, `scripts/`, `docs/`, `data/`, `models/`) and MIT `LICENSE`.
  - **Target Changes**: Directory layout, `LICENSE`, `.gitkeep` placeholders.
  - **Tests**: Verify package directories and import paths resolve under Python 3.11+.
  - **Review Checklist**: No third-party blobs committed; clean package `__init__.py` hierarchy.
  - **Acceptance Criteria**: Repository initializes cleanly with `git status` showing only intended structural files.

- **PR-002**: `Configure .gitignore, .env.example, and pytest project metadata`
  - **Issue / Task**: `ISSUE-002` / `TASK-002` | **Branch**: `chore/task-002-env-tooling` | **Status**: `Pending GitHub PR`
  - **Description**: Exclude virtual environments, secrets, local SQLite databases, and large datasets while exposing typed env defaults in `.env.example`.
  - **Target Changes**: `.gitignore`, `.env.example`, `pyproject.toml`.
  - **Tests**: `pytest --collect-only` recognizes `unit`, `integration`, and `api` markers.
  - **Review Checklist**: Zero secrets present in `.env.example`; ignore rules cover `*.db` and `.venv/`.
  - **Acceptance Criteria**: Git refuses to stage `.env` or `.venv`; pytest markers load without warnings.

- **PR-003**: `Define pinned Python dependencies in requirements.txt`
  - **Issue / Task**: `ISSUE-003` / `TASK-003` | **Branch**: `chore/task-003-requirements` | **Status**: `Pending GitHub PR`
  - **Description**: Declare bounded versions for FastAPI, SQLAlchemy 2.0, Argon2, Scikit-learn, Pandas, NLTK, Bleach, and Pytest.
  - **Target Changes**: `requirements.txt`.
  - **Tests**: Fresh virtualenv `pip install -r requirements.txt` completes cleanly on Python 3.13.
  - **Review Checklist**: Upper bounds prevent breaking major upgrades; `psycopg[binary]` included for PostgreSQL.
  - **Acceptance Criteria**: All imports succeed inside `.venv`.

- **PR-004**: `Document layered system architecture and security boundaries`
  - **Issue / Task**: `ISSUE-004` / `TASK-004` | **Branch**: `docs/task-004-architecture` | **Status**: `Pending GitHub PR`
  - **Description**: Author `docs/ARCHITECTURE.md` with Mermaid data-flow diagrams and trust boundary specifications.
  - **Target Changes**: `docs/ARCHITECTURE.md`.
  - **Tests**: Verify Mermaid syntax and alignment with planned module paths.
  - **Review Checklist**: Clearly distinguishes confidence vs certainty and static-only analysis rules.
  - **Acceptance Criteria**: All 8 modules and untrusted input boundaries are documented.

- **PR-005**: `Specify relational database schema for SQLite and PostgreSQL`
  - **Issue / Task**: `ISSUE-005` / `TASK-005` | **Branch**: `docs/task-005-db-schema` | **Status**: `Pending GitHub PR`
  - **Description**: Define ERD and normalized columns, foreign keys, cascades, and indexes across 8 core tables.
  - **Target Changes**: `docs/DATABASE_SCHEMA.md`.
  - **Tests**: Cross-check foreign key cascade design and portable SQL data types.
  - **Review Checklist**: No SQLite-only syntax; explicit indexes on query keys.
  - **Acceptance Criteria**: Schema supports Users, Analyses, URLs, Attachments, Signals, Models, AuditLogs, and Contacts.

- **PR-006**: `Add GitHub contribution guidelines, issue template, and PR template`
  - **Issue / Task**: `ISSUE-006` / `TASK-006` | **Branch**: `docs/task-006-github-templates` | **Status**: `Pending GitHub PR`
  - **Description**: Provide standardized contributor workflow, feature issue form, and security review PR checklist.
  - **Target Changes**: `CONTRIBUTING.md`, `.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/feature_task.md`.
  - **Tests**: Markdown formatting and template field inspection.
  - **Review Checklist**: PR template mandates test output and untrusted-input checks.
  - **Acceptance Criteria**: GitHub automatically renders issue/PR forms when pushed.

- **PR-007**: `Publish 200-task incremental commit roadmap`
  - **Issue / Task**: `ISSUE-007` / `TASK-007` | **Branch**: `docs/task-007-commit-roadmap` | **Status**: `Pending GitHub PR`
  - **Description**: Break project delivery into 200 verifiable commit tasks across 20 stages.
  - **Target Changes**: `docs/roadmap/COMMIT_ROADMAP.md`.
  - **Tests**: Verify task ID uniqueness (`TASK-001`..`TASK-200`) and non-duplication.
  - **Review Checklist**: Every task maps to real code/docs and verification steps.
  - **Acceptance Criteria**: Exactly 200 distinct tasks organized across all 20 stages.

- **PR-008**: `Publish 200-task pull request backlog with acceptance criteria`
  - **Issue / Task**: `ISSUE-008` / `TASK-008` | **Branch**: `docs/task-008-pr-roadmap` | **Status**: `Pending GitHub PR`
  - **Description**: Create full PR backlog specifying titles, branches, linked issues, checklists, and acceptance criteria.
  - **Target Changes**: `docs/roadmap/PR_ROADMAP.md`.
  - **Tests**: Verify `PR-001`..`PR-200` uniqueness and honest status markers.
  - **Review Checklist**: No simulated or falsely merged PR statuses.
  - **Acceptance Criteria**: All 200 PR tasks include issue references, tests, checklists, and acceptance criteria.

- **PR-009**: `Initialize CHANGELOG.md and raw dataset licensing guide`
  - **Issue / Task**: `ISSUE-009` / `TASK-009` | **Branch**: `docs/task-009-changelog-data` | **Status**: `Pending GitHub PR`
  - **Description**: Establish release changelog conventions and document open dataset URLs and licenses.
  - **Target Changes**: `CHANGELOG.md`, `data/raw/README.md`.
  - **Tests**: Verify dataset sources carry explicit open licenses (Apache, CC BY 4.0, CC BY-SA 4.0).
  - **Review Checklist**: Clear warning to keep large raw corpora untracked in Git.
  - **Acceptance Criteria**: Developers have unambiguous dataset download instructions.

- **PR-010**: `Add sanitized synthetic .eml sample fixtures for automated testing`
  - **Issue / Task**: `ISSUE-010` / `TASK-010` | **Branch**: `chore/task-010-eml-samples` | **Status**: `Pending GitHub PR`
  - **Description**: Provide safe RFC 5322 sample `.eml` files representing legitimate, spam, and credential-phishing emails.
  - **Target Changes**: `data/samples/*.eml`.
  - **Tests**: Parse all sample `.eml` files via Python `email.parser` without errors.
  - **Review Checklist**: Use reserved RFC 2606 domains (`example.com`, `example.org`) and benign payloads only.
  - **Acceptance Criteria**: Sample `.eml` files cover multipart HTML, headers, and mock safe attachment metadata.

---

## Stage 2: Backend Architecture (`PR-011` – `PR-020`)

- **PR-011**: `Implement Pydantic Settings configuration with startup validation`
  - **Issue / Task**: `ISSUE-011` / `TASK-011` | **Branch**: `feat/task-011-config` | **Status**: `Pending GitHub PR`
  - **Description**: Load and validate environment configuration for database, security secrets, upload limits, and ML paths.
  - **Target Changes**: `app/config.py`.
  - **Tests**: Unit tests verifying default settings, override loading, and production secret checks.
  - **Review Checklist**: Never print secrets; enforce sensible bounds on upload sizes.
  - **Acceptance Criteria**: `get_settings()` returns cached validated `Settings` instance.

- **PR-012**: `Configure structured rotating logger with secret redaction`
  - **Issue / Task**: `ISSUE-012` / `TASK-012` | **Branch**: `feat/task-012-logging` | **Status**: `Pending GitHub PR`
  - **Description**: Implement application logger formatting timestamps, levels, and redacting auth/session tokens.
  - **Target Changes**: `app/logging_config.py`.
  - **Tests**: Unit test asserting password/cookie strings are masked in log records.
  - **Review Checklist**: Safe Windows/Linux file handler rotation; no PII leaks.
  - **Acceptance Criteria**: Structured logs emit cleanly without crashing on concurrent writes.

- **PR-013**: `Implement domain exception hierarchy and HTTP error handlers`
  - **Issue / Task**: `ISSUE-013` / `TASK-013` | **Branch**: `feat/task-013-exceptions` | **Status**: `Pending GitHub PR`
  - **Description**: Map validation, auth, permission, payload size, rate limit, and internal exceptions to clean API/HTML responses.
  - **Target Changes**: `app/exceptions.py`.
  - **Tests**: API tests asserting consistent JSON error payload shape (`detail`, `error_code`) and no stack traces.
  - **Review Checklist**: Never leak tracebacks or internal SQL details in production HTTP responses.
  - **Acceptance Criteria**: 400/401/403/404/413/429/500 errors render consistently.

- **PR-014**: `Build FastAPI application factory and lifespan manager`
  - **Issue / Task**: `ISSUE-014` / `TASK-014` | **Branch**: `feat/task-014-app-factory` | **Status**: `Pending GitHub PR`
  - **Description**: Construct `create_app()` initializing DB tables, model predictor cache, routers, and static mounts.
  - **Target Changes**: `app/main.py`, `app/__init__.py`.
  - **Tests**: Startup/shutdown TestClient verification.
  - **Review Checklist**: Graceful degradation if model artifacts have not been trained yet.
  - **Acceptance Criteria**: App boots cleanly in both test and server modes.

- **PR-015**: `Add defensive HTTP security headers middleware`
  - **Issue / Task**: `ISSUE-015` / `TASK-015` | **Branch**: `feat/task-015-sec-headers` | **Status**: `Pending GitHub PR`
  - **Description**: Inject `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`.
  - **Target Changes**: `app/main.py`.
  - **Tests**: Assert security headers on HTML and JSON responses.
  - **Review Checklist**: CSP permits only self and required Bootstrap/Chart.js assets cleanly.
  - **Acceptance Criteria**: Every HTTP response contains strict defensive headers.

- **PR-016**: `Implement liveness and readiness health check endpoints`
  - **Issue / Task**: `ISSUE-016` / `TASK-016` | **Branch**: `feat/task-016-health-api` | **Status**: `Pending GitHub PR`
  - **Description**: Expose `/api/v1/health` reporting app uptime, database connectivity, and loaded ML model status.
  - **Target Changes**: `app/api/health.py`.
  - **Tests**: API test asserting 200 status and structured dependency health keys.
  - **Review Checklist**: Read-only probe; no sensitive environment dump.
  - **Acceptance Criteria**: Health endpoint reflects real DB ping and active model availability.

- **PR-017**: `Create dependency injection helpers for DB sessions and client IP`
  - **Issue / Task**: `ISSUE-017` / `TASK-017` | **Branch**: `feat/task-017-deps` | **Status**: `Pending GitHub PR`
  - **Description**: Centralize FastAPI `Depends` providers for SQLAlchemy session lifecycle and sanitized client IP lookup.
  - **Target Changes**: `app/api/deps.py`.
  - **Tests**: Verify session rollback/close on exception inside route handler.
  - **Review Checklist**: Do not blindly trust spoofable forwarded headers unless configured.
  - **Acceptance Criteria**: Zero leaked DB connections under concurrent test calls.

- **PR-018**: `Configure Jinja2 template engine and static asset mounting`
  - **Issue / Task**: `ISSUE-018` / `TASK-018` | **Branch**: `feat/task-018-templates` | **Status**: `Pending GitHub PR`
  - **Description**: Set up Jinja2 autoescaping, helper filters (date format, risk badge class), and `/static` route mounting.
  - **Target Changes**: `app/web/__init__.py`, `app/web/pages.py`.
  - **Tests**: Verify autoescape enabled and custom template filters format values safely.
  - **Review Checklist**: HTML autoescaping must remain strictly enabled.
  - **Acceptance Criteria**: Templates render cleanly with relative `/static/...` URLs.

- **PR-019**: `Implement sliding-window rate limiter for auth and analysis endpoints`
  - **Issue / Task**: `ISSUE-019` / `TASK-019` | **Branch**: `feat/task-019-rate-limiter` | **Status**: `Pending GitHub PR`
  - **Description**: Build thread-safe in-memory sliding-window rate limiter with automatic timestamp pruning.
  - **Target Changes**: `app/security/rate_limiter.py`.
  - **Tests**: Unit tests verifying threshold enforcement, window expiry, and pruning.
  - **Review Checklist**: Thread lock safety and bounded memory consumption.
  - **Acceptance Criteria**: Excess requests return HTTP 429 with `Retry-After` header.

- **PR-020**: `Register versioned /api/v1 routers and OpenAPI tags`
  - **Issue / Task**: `ISSUE-020` / `TASK-020` | **Branch**: `feat/task-020-api-router` | **Status**: `Pending GitHub PR`
  - **Description**: Wire modular API sub-routers with descriptive OpenAPI metadata and tags.
  - **Target Changes**: `app/api/__init__.py`.
  - **Tests**: Fetch `/openapi.json` and assert all expected tags and versioned paths exist.
  - **Review Checklist**: Consistent `/api/v1` prefix across all JSON endpoints.
  - **Acceptance Criteria**: OpenAPI docs load cleanly at `/docs`.

---

## Stage 3: Database Development (`PR-021` – `PR-030`)

- **PR-021**: `Implement SQLAlchemy 2.0 engine supporting SQLite and PostgreSQL`
  - **Issue / Task**: `ISSUE-021` / `TASK-021` | **Branch**: `feat/task-021-db-engine` | **Status**: `Pending GitHub PR`
  - **Description**: Configure SQLite `check_same_thread=False` + `PRAGMA foreign_keys=ON` alongside PostgreSQL connection pooling.
  - **Target Changes**: `app/database.py`.
  - **Tests**: Verify foreign key pragma active on SQLite connections.
  - **Review Checklist**: Clean `sessionmaker(autocommit=False, autoflush=False)`.
  - **Acceptance Criteria**: Both `sqlite://` and `postgresql+psycopg://` URLs construct valid engines.

- **PR-022**: `Define User ORM model with RBAC role and lockout tracking`
  - **Issue / Task**: `ISSUE-022` / `TASK-022` | **Branch**: `feat/task-022-user-model` | **Status**: `Pending GitHub PR`
  - **Description**: Create `User` table with unique email/username, Argon2 hash column, role (`user`/`admin`), and brute-force lockout timestamps.
  - **Target Changes**: `app/models/user.py`.
  - **Tests**: Test unique constraint violations and default field values.
  - **Review Checklist**: Never include `password_hash` in serialization helpers.
  - **Acceptance Criteria**: `User` model supports authentication, admin governance, and cascade links.

- **PR-023**: `Define EmailAnalysis ORM model for composite threat assessments`
  - **Issue / Task**: `ISSUE-023` / `TASK-023` | **Branch**: `feat/task-023-analysis-model` | **Status**: `Pending GitHub PR`
  - **Description**: Store parsed header summary, ML spam metrics, heuristic scores, risk band, and security certainty notes.
  - **Target Changes**: `app/models/analysis.py`.
  - **Tests**: Verify composite index creation and UUID uniqueness.
  - **Review Checklist**: Truncate/sanitize stored body excerpts safely.
  - **Acceptance Criteria**: Persists complete lifecycle of an analyzed email.

- **PR-024**: `Define UrlIndicator ORM model with cascade deletion`
  - **Issue / Task**: `ISSUE-024` / `TASK-024` | **Branch**: `feat/task-024-url-model` | **Status**: `Pending GitHub PR`
  - **Description**: Model extracted URLs, punycode/IP/shortener flags, anchor mismatch flag, and per-URL risk reasons.
  - **Target Changes**: `app/models/analysis.py`.
  - **Tests**: Deleting parent `EmailAnalysis` deletes child `UrlIndicator` rows.
  - **Review Checklist**: Store raw/defanged forms cleanly for safe rendering.
  - **Acceptance Criteria**: Child URL indicators query efficiently by `analysis_id`.

- **PR-025**: `Define AttachmentIndicator ORM model for safe metadata storage`
  - **Issue / Task**: `ISSUE-025` / `TASK-025` | **Branch**: `feat/task-025-attachment-model` | **Status**: `Pending GitHub PR`
  - **Description**: Persist attachment filename, MIME type, byte size, SHA-256 digest, Shannon entropy, and risk classification.
  - **Target Changes**: `app/models/analysis.py`.
  - **Tests**: Verify zero binary payload column exists (metadata only).
  - **Review Checklist**: Double-extension and executable flags persisted accurately.
  - **Acceptance Criteria**: Attachment forensic metadata is searchable without storing dangerous payloads.

- **PR-026**: `Define ThreatSignal ORM model for explainable indicator logging`
  - **Issue / Task**: `ISSUE-026` / `TASK-026` | **Branch**: `feat/task-026-signal-model` | **Status**: `Pending GitHub PR`
  - **Description**: Store categorized threat signals (`urgency`, `credential_harvest`, `spoofing`, `url`, `attachment`) with weights and excerpts.
  - **Target Changes**: `app/models/analysis.py`.
  - **Tests**: Verify signal aggregation by category and severity.
  - **Review Checklist**: Excerpts bounded in length for safe UI display.
  - **Acceptance Criteria**: Every risk score is backed by itemized `ThreatSignal` rows.

- **PR-027**: `Define ModelRegistryRecord ORM model for ML model metrics`
  - **Issue / Task**: `ISSUE-027` / `TASK-027` | **Branch**: `feat/task-027-ml-model` | **Status**: `Pending GitHub PR`
  - **Description**: Track algorithm name, artifact path, SHA-256 checksum, evaluation metrics, confusion matrix JSON, and active flag.
  - **Target Changes**: `app/models/ml_model.py`.
  - **Tests**: Test querying active model and ordering comparison metrics.
  - **Review Checklist**: Metrics nullable or strictly populated from real evaluation outputs.
  - **Acceptance Criteria**: Supports multi-model comparison and dynamic model selection.

- **PR-028**: `Define AuditLog and ContactInquiry ORM models`
  - **Issue / Task**: `ISSUE-028` / `TASK-028` | **Branch**: `feat/task-028-system-models` | **Status**: `Pending GitHub PR`
  - **Description**: Record security/admin audit events and user contact inquiries with triage statuses.
  - **Target Changes**: `app/models/system.py`, `app/models/__init__.py`.
  - **Tests**: Persist and filter audit actions and contact statuses.
  - **Review Checklist**: Nullable `user_id` with `SET NULL` on user deletion preserves audit trail.
  - **Acceptance Criteria**: All 8 ORM models import cleanly from `app.models`.

- **PR-029**: `Add declarative table initialization and idempotent DB bootstrap`
  - **Issue / Task**: `ISSUE-029` / `TASK-029` | **Branch**: `feat/task-029-db-init` | **Status**: `Pending GitHub PR`
  - **Description**: Implement `init_db()` creating tables safely without clobbering existing data.
  - **Target Changes**: `app/database.py`.
  - **Tests**: Call `init_db()` repeatedly in test suite and verify idempotency.
  - **Review Checklist**: Safe for concurrent startup checks.
  - **Acceptance Criteria**: Clean SQLite file initializes all tables on first run.

- **PR-030**: `Verify database constraints, cascades, and index definitions`
  - **Issue / Task**: `ISSUE-030` / `TASK-030` | **Branch**: `test/task-030-db-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Add unit tests verifying relational integrity, cascades, and uniqueness rules.
  - **Target Changes**: `tests/unit/test_database_models.py`.
  - **Tests**: `pytest tests/unit/test_database_models.py -v`.
  - **Review Checklist**: Isolated tmp database per test run.
  - **Acceptance Criteria**: 100% pass on model relationship and constraint assertions.

---

## Stage 4: Authentication (`PR-031` – `PR-040`)

- **PR-031**: `Implement Argon2id password hashing and strength validator`
  - **Issue / Task**: `ISSUE-031` / `TASK-031` | **Branch**: `feat/task-031-password-security` | **Status**: `Pending GitHub PR`
  - **Description**: Hash passwords using Argon2id, support automatic rehash checks, and enforce length/character-class complexity.
  - **Target Changes**: `app/security/password.py`.
  - **Tests**: Test hashing, verification, wrong password rejection, and weak password error messages.
  - **Review Checklist**: No plaintext logging; constant-time verification via Argon2.
  - **Acceptance Criteria**: Passwords satisfy OWASP hashing standards.

- **PR-032**: `Implement signed HTTP-only session token serializer`
  - **Issue / Task**: `ISSUE-032` / `TASK-032` | **Branch**: `feat/task-032-session-cookies` | **Status**: `Pending GitHub PR`
  - **Description**: Create `itsdangerous` signed session cookies containing user ID, session nonce, and expiry validation.
  - **Target Changes**: `app/security/session.py`.
  - **Tests**: Test signature tampering, max-age expiration, and cookie attributes (`httponly`, `samesite`).
  - **Review Checklist**: Salt separation between session and CSRF serializers.
  - **Acceptance Criteria**: Tampered or expired tokens always fail verification.

- **PR-033**: `Implement CSRF token generator and constant-time verifier`
  - **Issue / Task**: `ISSUE-033` / `TASK-033` | **Branch**: `feat/task-033-csrf` | **Status**: `Pending GitHub PR`
  - **Description**: Generate session-bound HMAC CSRF tokens validated via `hmac.compare_digest` on mutating endpoints.
  - **Target Changes**: `app/security/session.py`, `app/api/deps.py`.
  - **Tests**: Test valid token, missing token, and mismatched token rejection (403).
  - **Review Checklist**: Exempt only explicit safe-read endpoints (`GET`/`HEAD`) and JSON login/register bootstrap properly.
  - **Acceptance Criteria**: Mutating browser requests require valid CSRF proof.

- **PR-034**: `Define Pydantic schemas for registration, login, and user profile`
  - **Issue / Task**: `ISSUE-034` / `TASK-034` | **Branch**: `feat/task-034-auth-schemas` | **Status**: `Pending GitHub PR`
  - **Description**: Validate usernames, emails, full names, and passwords with explicit field constraints.
  - **Target Changes**: `app/schemas/auth.py`.
  - **Tests**: Test invalid emails, short usernames, and extra-field rejection.
  - **Review Checklist**: Response schemas exclude `password_hash`.
  - **Acceptance Criteria**: Malformed auth inputs return structured 422 errors.

- **PR-035**: `Implement AuthService registration, authentication, and lockout logic`
  - **Issue / Task**: `ISSUE-035` / `TASK-035` | **Branch**: `feat/task-035-auth-service` | **Status**: `Pending GitHub PR`
  - **Description**: Handle duplicate username/email conflicts, timing-safe dummy verification, and temporary lockout after 5 failures.
  - **Target Changes**: `app/services/auth_service.py`.
  - **Tests**: Test duplicate registration, lockout activation, and post-lockout recovery.
  - **Review Checklist**: Generic error message prevents user enumeration.
  - **Acceptance Criteria**: Auth service protects against credential stuffing and race issues.

- **PR-036**: `Implement FastAPI auth and admin RBAC dependencies`
  - **Issue / Task**: `ISSUE-036` / `TASK-036` | **Branch**: `feat/task-036-auth-deps` | **Status**: `Pending GitHub PR`
  - **Description**: Implement `get_optional_user`, `get_current_user`, and `require_admin` checks verifying active status.
  - **Target Changes**: `app/api/deps.py`.
  - **Tests**: Verify inactive user rejection and non-admin 403 error on admin routes.
  - **Review Checklist**: Inactive/suspended accounts are immediately locked out of existing sessions.
  - **Acceptance Criteria**: Protected API and web routes enforce strict RBAC.

- **PR-037**: `Expose authentication REST API endpoints`
  - **Issue / Task**: `ISSUE-037` / `TASK-037` | **Branch**: `feat/task-037-auth-api` | **Status**: `Pending GitHub PR`
  - **Description**: Implement `/api/v1/auth/register`, `/login`, `/logout`, `/me`, and `/csrf`.
  - **Target Changes**: `app/api/auth.py`.
  - **Tests**: API tests verifying cookie issuance, `/me` retrieval, and logout cookie clearing.
  - **Review Checklist**: Rate-limit protection applied to `/login` and `/register`.
  - **Acceptance Criteria**: Full auth lifecycle works via both REST JSON and browser cookies.

- **PR-038**: `Wire web login, registration, and logout page handlers`
  - **Issue / Task**: `ISSUE-038` / `TASK-038` | **Branch**: `feat/task-038-web-auth` | **Status**: `Pending GitHub PR`
  - **Description**: Connect `/login`, `/register`, and `/logout` web routes with safe redirect validation.
  - **Target Changes**: `app/web/pages.py`.
  - **Tests**: Test form submissions and open-redirect prevention on `next` param.
  - **Review Checklist**: Never redirect to external domains via `next` parameter.
  - **Acceptance Criteria**: Users register, log in, and log out smoothly through the UI.

- **PR-039**: `Log authentication lifecycle events to AuditLog`
  - **Issue / Task**: `ISSUE-039` / `TASK-039` | **Branch**: `feat/task-039-auth-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Persist `REGISTER`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `ACCOUNT_LOCKED`, and `LOGOUT` audit records.
  - **Target Changes**: `app/services/auth_service.py`.
  - **Tests**: Assert audit rows created with client IP and outcome details.
  - **Review Checklist**: Never log submitted plaintext passwords inside `details`.
  - **Acceptance Criteria**: Security timeline shows all authentication actions.

- **PR-040**: `Build authentication and session security test suite`
  - **Issue / Task**: `ISSUE-040` / `TASK-040` | **Branch**: `test/task-040-auth-suite` | **Status**: `Pending GitHub PR`
  - **Description**: Add integration and API tests covering registration, lockout, tampering, and RBAC.
  - **Target Changes**: `tests/integration/test_auth_flow.py`, `tests/api/test_api_auth.py`.
  - **Tests**: `pytest tests/integration/test_auth_flow.py tests/api/test_api_auth.py -v`.
  - **Review Checklist**: Covers both positive and negative security scenarios.
  - **Acceptance Criteria**: All auth tests pass cleanly.

---

## Stage 5: Email Parsing (`PR-041` – `PR-050`)

- **PR-041**: `Implement upload_guard for .eml size, extension, and MIME depth`
  - **Issue / Task**: `ISSUE-041` / `TASK-041` | **Branch**: `feat/task-041-upload-guard` | **Status**: `Pending GitHub PR`
  - **Description**: Enforce 5 MB upload ceiling, valid `.eml` filename sanitization, and binary/executable header rejection.
  - **Target Changes**: `app/security/upload_guard.py`.
  - **Tests**: Reject `.exe`, MZ/ELF magic bytes, empty files, and >5 MB payloads with 400/413.
  - **Review Checklist**: Never write uploaded files to executable paths.
  - **Acceptance Criteria**: Untrusted uploads are rejected before full MIME parsing.

- **PR-042**: `Implement RFC 5322 email header extraction and UTF-8 decoding`
  - **Issue / Task**: `ISSUE-042` / `TASK-042` | **Branch**: `feat/task-042-header-parser` | **Status**: `Pending GitHub PR`
  - **Description**: Parse `From`, `To`, `Reply-To`, `Return-Path`, `Subject`, `Date`, and `Message-ID` safely using `email.policy.default`.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Test RFC 2047 encoded headers (`=?UTF-8?B?...?=`) and malformed address headers.
  - **Review Checklist**: Handle malformed addresses gracefully without raising uncaught `HeaderParseError`.
  - **Acceptance Criteria**: Structured sender display name, address, and domain extracted accurately.

- **PR-043**: `Implement SPF, DKIM, and DMARC Authentication-Results parser`
  - **Issue / Task**: `ISSUE-043` / `TASK-043` | **Branch**: `feat/task-043-auth-results` | **Status**: `Pending GitHub PR`
  - **Description**: Parse `Authentication-Results` and `Received-SPF` headers into normalized `pass`/`fail`/`softfail`/`none`/`absent` values.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Test multi-line `Authentication-Results` with mixed pass/fail statuses.
  - **Review Checklist**: Distinguish explicit `fail` from absent headers (common in pasted snippets).
  - **Acceptance Criteria**: Auth header outcomes surface cleanly in phishing and UI layers.

- **PR-044**: `Extract Received header hop count and relay metadata`
  - **Issue / Task**: `ISSUE-044` / `TASK-044` | **Branch**: `feat/task-044-received-hops` | **Status**: `Pending GitHub PR`
  - **Description**: Inspect `Received` header chain count and identify suspicious local/forged relay strings.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Verify hop counting across 0-hop raw pastes and multi-hop `.eml` samples.
  - **Review Checklist**: Bound stored header metadata size.
  - **Acceptance Criteria**: Relay hop count assists header anomaly detection.

- **PR-045**: `Implement bounded MIME tree walker for plain and HTML bodies`
  - **Issue / Task**: `ISSUE-045` / `TASK-045` | **Branch**: `feat/task-045-mime-walker` | **Status**: `Pending GitHub PR`
  - **Description**: Traverse nested MIME parts safely up to `MAX_MIME_PARTS` (64), decoding charsets with fallback error replacement.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Test `multipart/alternative`, `multipart/mixed`, and excessive-part denial.
  - **Review Checklist**: Anti-DoS recursion/part limit enforced.
  - **Acceptance Criteria**: Plain and HTML content recovered cleanly from complex MIME emails.

- **PR-046**: `Implement metadata-only attachment forensic inspector`
  - **Issue / Task**: `ISSUE-046` / `TASK-046` | **Branch**: `feat/task-046-attachment-meta` | **Status**: `Pending GitHub PR`
  - **Description**: Calculate SHA-256, Shannon entropy, double-extension check (e.g. `invoice.pdf.exe`), and risky extension scoring in memory.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Unit test detecting `.html`, `.js`, `.iso`, `.exe`, `.xlsm`, and double-extension tricks.
  - **Review Checklist**: Zero disk writes and zero attachment execution.
  - **Acceptance Criteria**: Attachment risk indicators computed purely in memory.

- **PR-047**: `Support raw pasted-email parsing for both full headers and snippet text`
  - **Issue / Task**: `ISSUE-047` / `TASK-047` | **Branch**: `feat/task-047-raw-paste` | **Status**: `Pending GitHub PR`
  - **Description**: Parse pasted text seamlessly whether users provide full RFC headers or just subject/body text fields.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Test headerless paste vs full-header paste parity.
  - **Review Checklist**: Explicit fallback source tagging (`pasted_text` vs `eml_upload`).
  - **Acceptance Criteria**: Both UX modes produce valid `ParsedEmail` objects.

- **PR-048**: `Normalize parser output into immutable ParsedEmail structure`
  - **Issue / Task**: `ISSUE-048` / `TASK-048` | **Branch**: `feat/task-048-parsed-schema` | **Status**: `Pending GitHub PR`
  - **Description**: Define typed dataclasses encapsulating headers, bodies, attachments, and parse warnings.
  - **Target Changes**: `app/services/email_parser.py`.
  - **Tests**: Validate consistent attributes across all sample fixtures.
  - **Review Checklist**: Include content SHA-256 digest for audit deduplication.
  - **Acceptance Criteria**: Downstream services consume a single uniform interface.

- **PR-049**: `Sanitize HTML excerpts and filenames using Bleach`
  - **Issue / Task**: `ISSUE-049` / `TASK-049` | **Branch**: `feat/task-049-sanitizer` | **Status**: `Pending GitHub PR`
  - **Description**: Implement HTML tag stripping/sanitization, filename scrubbing, and CSV formula-escaping helpers.
  - **Target Changes**: `app/security/sanitizer.py`.
  - **Tests**: Test `<script>`, `onerror=`, `javascript:`, and path-traversal strings.
  - **Review Checklist**: Safe defaults deny inline event handlers and active scripts.
  - **Acceptance Criteria**: No unsafe HTML ever reaches database excerpts or Jinja templates.

- **PR-050**: `Build comprehensive email parser unit test suite`
  - **Issue / Task**: `ISSUE-050` / `TASK-050` | **Branch**: `test/task-050-parser-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Test charset edge cases, malformed MIME boundaries, attachments, and oversized uploads.
  - **Target Changes**: `tests/unit/test_email_parser.py`.
  - **Tests**: `pytest tests/unit/test_email_parser.py -v`.
  - **Review Checklist**: Use sanitized fixtures only.
  - **Acceptance Criteria**: All parser tests pass with zero warnings.

---

## Stage 6: Text Preprocessing (`PR-051` – `PR-060`)

- **PR-051**: `Implement HTML-to-visible-text extractor using BeautifulSoup`
  - **Issue / Task**: `ISSUE-051` / `TASK-051` | **Branch**: `feat/task-051-html-text` | **Status**: `Pending GitHub PR`
  - **Description**: Strip `<script>`, `<style>`, and comments while extracting clean visible text from HTML email parts.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Test noisy marketing HTML emails and script-laden phishing HTML.
  - **Review Checklist**: Preserve spacing between block elements so tokens don't concatenate.
  - **Acceptance Criteria**: HTML emails yield clean natural language tokens.

- **PR-052**: `Normalize zero-width characters and Unicode homoglyph obfuscation`
  - **Issue / Task**: `ISSUE-052` / `TASK-052` | **Branch**: `feat/task-052-unicode-norm` | **Status**: `Pending GitHub PR`
  - **Description**: Strip zero-width joiners/spaces (`\u200b`, `\ufeff`) and apply NFKC Unicode normalization to defeat spam obfuscation.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Test obfuscated `p\u200ba\u200by\u200bpal` and full-width character normalization.
  - **Review Checklist**: Also record an obfuscation indicator flag when zero-width abuse is detected.
  - **Acceptance Criteria**: Obfuscated words normalize cleanly before tokenization and scanning.

- **PR-053**: `Implement NLTK tokenizer with offline regex fallback`
  - **Issue / Task**: `ISSUE-053` / `TASK-053` | **Branch**: `feat/task-053-tokenizer` | **Status**: `Pending GitHub PR`
  - **Description**: Configure NLTK punkt tokenization loaded from local `NLTK_DATA_DIR` with deterministic fallback if corpus missing.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Test both NLTK-present and fallback-only execution paths.
  - **Review Checklist**: Never auto-download corpora inside request handling path.
  - **Acceptance Criteria**: Tokenization never crashes in offline/sandbox environments.

- **PR-054**: `Implement stop-word removal preserving security-relevant negations`
  - **Issue / Task**: `ISSUE-054` / `TASK-054` | **Branch**: `feat/task-054-stopwords` | **Status**: `Pending GitHub PR`
  - **Description**: Remove low-information English stop words while retaining imperative/security terms (`verify`, `urgent`, `suspended`, `not`).
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Verify retention of negation and security action tokens.
  - **Review Checklist**: Curated fallback stopword set available offline.
  - **Acceptance Criteria**: TF-IDF noise drops without losing phishing intent signals.

- **PR-055**: `Implement URL/email/currency masking and Porter stemming`
  - **Issue / Task**: `ISSUE-055` / `TASK-055` | **Branch**: `feat/task-055-masking-stem` | **Status**: `Pending GitHub PR`
  - **Description**: Replace raw URLs, email addresses, and currency values with standardized semantic tokens (`__URL__`, `__EMAIL__`, `__MONEY__`) prior to stemming.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Verify consistent semantic token replacement across spam templates.
  - **Review Checklist**: Keep raw text untouched for downstream URL/phishing scanners.
  - **Acceptance Criteria**: Improves generalization across unseen spam domains and dollar amounts.

- **PR-056**: `Extract deterministic lexical features for ML and heuristic scoring`
  - **Issue / Task**: `ISSUE-056` / `TASK-056` | **Branch**: `feat/task-056-lexical-features` | **Status**: `Pending GitHub PR`
  - **Description**: Compute uppercase ratio, exclamation density, digit ratio, currency symbol count, HTML ratio, and zero-width char count.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Test boundary conditions (empty string, all-caps spam, clean prose).
  - **Review Checklist**: Division-by-zero guards on empty bodies.
  - **Acceptance Criteria**: Outputs fixed-length numeric feature dict without NaNs.

- **PR-057**: `Implement categorized suspicious keyword and phrase scanner`
  - **Issue / Task**: `ISSUE-057` / `TASK-057` | **Branch**: `feat/task-057-keyword-scanner` | **Status**: `Pending GitHub PR`
  - **Description**: Scan normalized text for suspicious spam/phishing phrase patterns and capture exact matched snippets.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Verify matches across lottery, crypto scam, urgency, and invoice fraud samples.
  - **Review Checklist**: Precompiled regex patterns for O(n) scanning.
  - **Acceptance Criteria**: Returns structured list of matched phrases and categories.

- **PR-058**: `Package TextPreprocessor for sklearn pipeline integration`
  - **Issue / Task**: `ISSUE-058` / `TASK-058` | **Branch**: `feat/task-058-sklearn-prep` | **Status**: `Pending GitHub PR`
  - **Description**: Expose clean batch-callable normalization interface compatible with Scikit-learn `FunctionTransformer`.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Verify pickle/joblib serialization compatibility.
  - **Review Checklist**: Stateless transformation prevents any data leakage.
  - **Acceptance Criteria**: Pipeline serializes and reloads cleanly via `joblib`.

- **PR-059**: `Optimize preprocessing throughput for multi-thousand email corpora`
  - **Issue / Task**: `ISSUE-059` / `TASK-059` | **Branch**: `feat/task-059-prep-perf` | **Status**: `Pending GitHub PR`
  - **Description**: Precompile regex patterns and bound oversized body scans during batch training.
  - **Target Changes**: `app/services/text_preprocessor.py`.
  - **Tests**: Benchmark 1,000-message preprocessing execution time.
  - **Review Checklist**: Memory-bounded string slicing.
  - **Acceptance Criteria**: Fast batch preprocessing during dataset training.

- **PR-060**: `Add text preprocessor unit test suite`
  - **Issue / Task**: `ISSUE-060` / `TASK-060` | **Branch**: `test/task-060-prep-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Cover HTML stripping, obfuscation removal, masking, lexical stats, and empty-string handling.
  - **Target Changes**: `tests/unit/test_text_preprocessor.py`.
  - **Tests**: `pytest tests/unit/test_text_preprocessor.py -v`.
  - **Review Checklist**: Deterministic assertions independent of network state.
  - **Acceptance Criteria**: All NLP preprocessing tests pass.

---

## Stage 7: Spam Detection (`PR-061` – `PR-070`)

- **PR-061**: `Create CLI script to download open-licensed spam and phishing corpora`
  - **Issue / Task**: `ISSUE-061` / `TASK-061` | **Branch**: `feat/task-061-dataset-cli` | **Status**: `Pending GitHub PR`
  - **Description**: Implement `scripts/download_datasets.py` downloading Apache SpamAssassin, UCI SMS Spam, and CC BY-SA 4.0 phishing corpus with manifest tracking.
  - **Target Changes**: `scripts/download_datasets.py`.
  - **Tests**: Verify dry-run/manifest verification logic and archive extraction safety (anti-path-traversal).
  - **Review Checklist**: Protect against tar/zip slip when extracting downloaded archives.
  - **Acceptance Criteria**: Reproducibly fetches open-licensed corpora into `data/raw/`.

- **PR-062**: `Implement dataset loader with cleaning, null handling, and deduplication`
  - **Issue / Task**: `ISSUE-062` / `TASK-062` | **Branch**: `feat/task-062-dataset-loader` | **Status**: `Pending GitHub PR`
  - **Description**: Parse SpamAssassin RFC files + CSV corpora into unified `(text, label, source)` DataFrame, dropping nulls, short noise, and SHA-256 duplicates.
  - **Target Changes**: `app/ml/dataset_loader.py`.
  - **Tests**: Unit tests on dirty CSV rows, missing labels, and duplicate texts.
  - **Review Checklist**: Log exact cleaning counts (raw -> deduplicated -> split).
  - **Acceptance Criteria**: Clean DataFrame free of nulls and duplicate email bodies.

- **PR-063**: `Enforce leakage-free stratified train/test splitting`
  - **Issue / Task**: `ISSUE-063` / `TASK-063` | **Branch**: `feat/task-063-leakage-split` | **Status**: `Pending GitHub PR`
  - **Description**: Split deduplicated dataset using `train_test_split(..., stratify=y, random_state=42)` before fitting any TF-IDF or scaler.
  - **Target Changes**: `app/ml/dataset_loader.py`.
  - **Tests**: Assert zero content-hash intersection between train and test splits.
  - **Review Checklist**: Verify near-exact duplicate check across splits.
  - **Acceptance Criteria**: Zero train/test leakage confirmed programmatically.

- **PR-064**: `Build leakage-free TF-IDF and lexical feature ColumnTransformer`
  - **Issue / Task**: `ISSUE-064` / `TASK-064` | **Branch**: `feat/task-064-tfidf-features` | **Status**: `Pending GitHub PR`
  - **Description**: Combine unigram/bigram `TfidfVectorizer` with scaled `LexicalFeatureTransformer` inside a Scikit-learn `FeatureUnion`/`ColumnTransformer`.
  - **Target Changes**: `app/ml/feature_engineering.py`.
  - **Tests**: Verify fit only on train matrix and transform shape alignment.
  - **Review Checklist**: Cap `max_features` for fast inference and low memory usage.
  - **Acceptance Criteria**: Unified pipeline transforms raw email text cleanly.

- **PR-065**: `Implement multi-algorithm ML trainer (Naive Bayes, Logistic Regression, Random Forest)`
  - **Issue / Task**: `ISSUE-065` / `TASK-065` | **Branch**: `feat/task-065-ml-trainer` | **Status**: `Pending GitHub PR`
  - **Description**: Train and compare MultinomialNB (TF-IDF branch), LogisticRegression, and RandomForestClassifier on identical splits.
  - **Target Changes**: `app/ml/trainer.py`.
  - **Tests**: Train models on synthetic fixture dataset inside unit test without network dependency.
  - **Review Checklist**: No hardcoded predictions or synthetic metric overrides.
  - **Acceptance Criteria**: All three classifiers train, predict probabilities, and export real metrics.

- **PR-066**: `Compute Accuracy, Precision, Recall, F1, Confusion Matrix, and ROC-AUC`
  - **Issue / Task**: `ISSUE-066` / `TASK-066` | **Branch**: `feat/task-066-ml-metrics` | **Status**: `Pending GitHub PR`
  - **Description**: Evaluate each model strictly on the unseen test split and output structured `EvaluationMetrics`.
  - **Target Changes**: `app/ml/trainer.py`.
  - **Tests**: Verify metric computation against known ground-truth arrays.
  - **Review Checklist**: Handle single-class edge case safely in ROC-AUC helper.
  - **Acceptance Criteria**: Evaluation table accurately compares all three models.

- **PR-067**: `Serialize trained pipelines with SHA-256 checksums and manifest`
  - **Issue / Task**: `ISSUE-067` / `TASK-067` | **Branch**: `feat/task-067-ml-registry` | **Status**: `Pending GitHub PR`
  - **Description**: Save `.joblib` artifacts, compute SHA-256 digests, and write `models/model_manifest.json` with dataset provenance.
  - **Target Changes**: `app/ml/registry.py`.
  - **Tests**: Verify checksum mismatch raises integrity error on load.
  - **Review Checklist**: Never load untrusted joblib files if SHA-256 verification fails.
  - **Acceptance Criteria**: Integrity-checked model registry supports hot-swapping active algorithm.

- **PR-068**: `Implement thread-safe SpamPredictor with TF-IDF token attribution`
  - **Issue / Task**: `ISSUE-068` / `TASK-068` | **Branch**: `feat/task-068-ml-predictor` | **Status**: `Pending GitHub PR`
  - **Description**: Predict spam probability (`0.0..1.0`), derive model confidence, and surface top contributing TF-IDF tokens per email.
  - **Target Changes**: `app/ml/predictor.py`.
  - **Tests**: Test prediction output schema and top-token explainability.
  - **Review Checklist**: Distinguish `ml_probability` from `ml_confidence` cleanly.
  - **Acceptance Criteria**: Inference runs in milliseconds with explainable token drivers.

- **PR-069**: `Build scripts/train_models.py CLI for training and DB registration`
  - **Issue / Task**: `ISSUE-069` / `TASK-069` | **Branch**: `feat/task-069-train-cli` | **Status**: `Pending GitHub PR`
  - **Description**: Execute full training pipeline from local datasets, persist metrics into `ModelRegistryRecord`, and select highest-F1 active model.
  - **Target Changes**: `scripts/train_models.py`.
  - **Tests**: Execute script end-to-end and inspect `models/model_manifest.json`.
  - **Review Checklist**: Prints real dataset counts and evaluation metrics to stdout.
  - **Acceptance Criteria**: Production models trained on real corpora are ready for inference.

- **PR-070**: `Build ML pipeline unit and integrity test suite`
  - **Issue / Task**: `ISSUE-070` / `TASK-070` | **Branch**: `test/task-070-ml-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Test dataset cleaning, leakage prevention, training pipeline, checksum tampering detection, and predictor output.
  - **Target Changes**: `tests/unit/test_ml_pipeline.py`.
  - **Tests**: `pytest tests/unit/test_ml_pipeline.py -v`.
  - **Review Checklist**: Fast self-contained execution using temp dir.
  - **Acceptance Criteria**: All ML unit tests pass reliably.

---

## Stage 8: Phishing Detection (`PR-071` – `PR-080`)

- **PR-071**: `Define PhishingAssessment and ThreatSignal domain structures`
  - **Issue / Task**: `ISSUE-071` / `TASK-071` | **Branch**: `feat/task-071-phishing-types` | **Status**: `Pending GitHub PR`
  - **Description**: Define immutable result structures for phishing scores, social-engineering categories, and explainable signals.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Validate field defaults and score clamping (`0..100`).
  - **Review Checklist**: Clean separation between signal extraction and score aggregation.
  - **Acceptance Criteria**: Consistent threat signal schema across phishing, URL, and attachment engines.

- **PR-072**: `Implement urgency, coercion, and account-suspension cue detector`
  - **Issue / Task**: `ISSUE-072` / `TASK-072` | **Branch**: `feat/task-072-urgency-cues` | **Status**: `Pending GitHub PR`
  - **Description**: Detect countdown deadlines, account closure threats, and legal/compliance intimidation phrases.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test phishing urgency prompts vs normal meeting reminders.
  - **Review Checklist**: Avoid false positives on benign phrases like "please respond".
  - **Acceptance Criteria**: Accurately isolates coercive language with matched excerpts.

- **PR-073**: `Implement credential harvesting, MFA/OTP, and BEC payment detectors`
  - **Issue / Task**: `ISSUE-073` / `TASK-073` | **Branch**: `feat/task-073-credential-bec` | **Status**: `Pending GitHub PR`
  - **Description**: Identify password reset traps, SSN/banking requests, gift card/wire BEC lures, and OTP/PIN requests.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test payroll diversion, wire transfer, and credential harvest templates.
  - **Review Checklist**: Assign higher severity weights to direct credential/wire requests.
  - **Acceptance Criteria**: Credential and BEC indicators trigger high-severity signals.

- **PR-074**: `Implement display-name brand impersonation detector`
  - **Issue / Task**: `ISSUE-074` / `TASK-074` | **Branch**: `feat/task-074-brand-spoof` | **Status**: `Pending GitHub PR`
  - **Description**: Detect mismatch when `From` display name claims a trusted brand (e.g., Microsoft, PayPal, Bank) while sender domain is unrelated.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test `"Microsoft Support" <alerts@random-domain.xyz>` vs legitimate `@microsoft.com`.
  - **Review Checklist**: Curated brand-to-official-domains map prevents false positives.
  - **Acceptance Criteria**: Display-name brand spoofing is caught reliably.

- **PR-075**: `Analyze From vs Reply-To vs Return-Path domain inconsistencies`
  - **Issue / Task**: `ISSUE-075` / `TASK-075` | **Branch**: `feat/task-075-sender-mismatch` | **Status**: `Pending GitHub PR`
  - **Description**: Compare registered root domains across `From`, `Reply-To`, and `Return-Path`, flagging cross-domain reply hijacking.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test freemail `Reply-To` override on corporate-looking `From` header.
  - **Review Checklist**: Tolerate legitimate subdomain alignment (e.g. `mail.bank.com` vs `bank.com`).
  - **Acceptance Criteria**: Sender reply-hijacking attempts increase sender risk score.

- **PR-076**: `Evaluate SPF, DKIM, and DMARC header failure and alignment`
  - **Issue / Task**: `ISSUE-076` / `TASK-076` | **Branch**: `feat/task-076-auth-headers` | **Status**: `Pending GitHub PR`
  - **Description**: Score explicit authentication failures (`spf=fail`, `dmarc=fail`) heavily while treating absent headers neutrally on pasted snippets.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Verify explicit failure adds high risk while pasted headerless text stays calibrated.
  - **Review Checklist**: Document header absence inside certainty notes.
  - **Acceptance Criteria**: Header auth scoring avoids penalizing simple pasted snippets unfairly.

- **PR-077**: `Detect deceptive HTML phishing tricks (hidden text, form actions, tracking pixels)`
  - **Issue / Task**: `ISSUE-077` / `TASK-077` | **Branch**: `feat/task-077-html-tricks` | **Status**: `Pending GitHub PR`
  - **Description**: Inspect HTML email body for `display:none`/`opacity:0` hidden spam text, embedded `<form action>` credential stealers, and 1x1 pixels.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test hidden span injection and external `<form>` action HTML email.
  - **Review Checklist**: Static BeautifulSoup inspection only; never render untrusted HTML.
  - **Acceptance Criteria**: Deceptive HTML structural cues generate clear threat signals.

- **PR-078**: `Compute normalized phishing score and confidence breakdown`
  - **Issue / Task**: `ISSUE-078` / `TASK-078` | **Branch**: `feat/task-078-phishing-score` | **Status**: `Pending GitHub PR`
  - **Description**: Aggregate triggered heuristic signals with category saturation caps into `0..100` phishing score and sender anomaly score.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Test multi-cue phishing email vs clean newsletter.
  - **Review Checklist**: Diminishing returns within a single cue category prevent noisy inflation.
  - **Acceptance Criteria**: Balanced, explainable phishing score across real-world scenarios.

- **PR-079**: `Add social-engineering taxonomy classification counts`
  - **Issue / Task**: `ISSUE-079` / `TASK-079` | **Branch**: `feat/task-079-taxonomy` | **Status**: `Pending GitHub PR`
  - **Description**: Tag triggered signals with standardized social-engineering categories for dashboard analytics and report filters.
  - **Target Changes**: `app/services/phishing_detector.py`.
  - **Tests**: Verify category counts aggregate cleanly into dashboard stats.
  - **Review Checklist**: Consistent enum/string constants shared with UI badges.
  - **Acceptance Criteria**: Reports display clear social-engineering attack vectors.

- **PR-080**: `Build phishing detector unit test suite`
  - **Issue / Task**: `ISSUE-080` / `TASK-080` | **Branch**: `test/task-080-phishing-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Test BEC, brand impersonation, HTML traps, header failures, and benign false-positive safeguards.
  - **Target Changes**: `tests/unit/test_phishing_detector.py`.
  - **Tests**: `pytest tests/unit/test_phishing_detector.py -v`.
  - **Review Checklist**: Verify zero network dependencies.
  - **Acceptance Criteria**: All phishing detector unit tests pass.

---

## Stage 9: URL Analysis (`PR-081` – `PR-090`)

- **PR-081**: `Implement static URL extraction from plaintext and HTML anchor tags`
  - **Issue / Task**: `ISSUE-081` / `TASK-081` | **Branch**: `feat/task-081-url-extractor` | **Status**: `Pending GitHub PR`
  - **Description**: Extract HTTP/HTTPS URLs from plain text and `<a href>` attributes, capturing anchor visible text for mismatch detection.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test trailing punctuation stripping, duplicate normalization, and anchor extraction.
  - **Review Checklist**: Enforce `MAX_ANALYSIS_URLS` limit to guard against URL-flood DoS.
  - **Acceptance Criteria**: Accurately collects URLs and anchor context without external fetches.

- **PR-082**: `Detect deceptive HTML anchor text vs href domain mismatches`
  - **Issue / Task**: `ISSUE-082` / `TASK-082` | **Branch**: `feat/task-082-anchor-mismatch` | **Status**: `Pending GitHub PR`
  - **Description**: Flag anchors where visible link text looks like a trusted domain (e.g. `https://bank.com`) while `href` points elsewhere.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test `<a href="https://evil.example/steal">https://paypal.com/login</a>`.
  - **Review Checklist**: Ignore harmless non-domain CTA text like "Click here to view".
  - **Acceptance Criteria**: Anchor domain spoofing flags high-severity URL risk.

- **PR-083**: `Detect IP-literal URLs, non-standard ports, and @ userinfo tricks`
  - **Issue / Task**: `ISSUE-083` / `TASK-083` | **Branch**: `feat/task-083-url-syntax-traps` | **Status**: `Pending GitHub PR`
  - **Description**: Flag `http://198.51.100.12/login`, unusual ports (`:8088`), and `https://trusted.com@evil.example` userinfo obfuscation.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test IPv4, IPv6, port, and `@` credential-trick URLs.
  - **Review Checklist**: Handle malformed IPv6 brackets safely via `urllib.parse`.
  - **Acceptance Criteria**: Obfuscated syntactic URL traps are caught reliably.

- **PR-084**: `Detect punycode (xn--) and IDN homograph patterns`
  - **Issue / Task**: `ISSUE-084` / `TASK-084` | **Branch**: `feat/task-084-punycode-idn` | **Status**: `Pending GitHub PR`
  - **Description**: Identify `xn--` punycode domain labels and mixed Unicode scripts indicative of homograph spoofing.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test `https://xn--pple-43d.example/verify` and non-ASCII domain URLs.
  - **Review Checklist**: Explain punycode risk clearly in UI reason text.
  - **Acceptance Criteria**: IDN homograph candidates trigger high-risk URL flags.

- **PR-085**: `Flag URL shorteners and open-redirect indicator parameters`
  - **Issue / Task**: `ISSUE-085` / `TASK-085` | **Branch**: `feat/task-085-shorteners` | **Status**: `Pending GitHub PR`
  - **Description**: Flag common link shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, etc.) and embedded `?redirect=http...` parameters statically.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test shortener domains and nested `url=`/`next=` redirect query strings.
  - **Review Checklist**: Never resolve shorteners over the network.
  - **Acceptance Criteria**: Opaque destination URLs are clearly flagged for manual caution.

- **PR-086**: `Implement Levenshtein edit-distance brand-typosquatting detector`
  - **Issue / Task**: `ISSUE-086` / `TASK-086` | **Branch**: `feat/task-086-typosquatting` | **Status**: `Pending GitHub PR`
  - **Description**: Measure edit distance and leetspeak substitutions (`0->o`, `1->l`, `rn->m`) against high-value target brands.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test `paypa1.com`, `micros0ft-auth.example`, `arnazon-support.com` vs legitimate brands.
  - **Review Checklist**: Exact official domain matches must receive zero spoof penalty.
  - **Acceptance Criteria**: Brand typosquatting identifies target brand and rationale.

- **PR-087**: `Score suspicious TLDs, excessive subdomains, path entropy, and login traps`
  - **Issue / Task**: `ISSUE-087` / `TASK-087` | **Branch**: `feat/task-087-url-heuristics` | **Status**: `Pending GitHub PR`
  - **Description**: Inspect subdomain depth (`>=4`), high-abuse TLDs, insecure HTTP on login paths, and high Shannon entropy URL strings.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test deep deceptive domain `login.microsoft.com.security-check.top/verify`.
  - **Review Checklist**: Combine `tldextract` with offline suffix list for zero network calls.
  - **Acceptance Criteria**: Multi-factor URL heuristics score deceptive links accurately.

- **PR-088**: `Enforce safe URL defanging (hxxp / [.]) for storage and UI`
  - **Issue / Task**: `ISSUE-088` / `TASK-088` | **Branch**: `feat/task-088-url-defang` | **Status**: `Pending GitHub PR`
  - **Description**: Provide `defang_url()` converting `http`->`hxxp` and `.`->`[.]` so suspicious URLs are never rendered as clickable live hyperlinks.
  - **Target Changes**: `app/services/url_analyzer.py`, `app/security/sanitizer.py`.
  - **Tests**: Assert defanged links never include active `href="http..."` in reports.
  - **Review Checklist**: Ensure analysts can inspect indicators safely without accidental clicks.
  - **Acceptance Criteria**: All URL tables present non-clickable defanged representations.

- **PR-089**: `Aggregate per-URL threat ratings into email-level URL risk score`
  - **Issue / Task**: `ISSUE-089` / `TASK-089` | **Branch**: `feat/task-089-url-scoring` | **Status**: `Pending GitHub PR`
  - **Description**: Compute overall URL risk score using peak URL severity plus multi-link risk escalation.
  - **Target Changes**: `app/services/url_analyzer.py`.
  - **Tests**: Test single malicious link vs multiple clean links.
  - **Review Checklist**: Clean emails with 0 URLs yield `0.0` URL risk.
  - **Acceptance Criteria**: URL risk feeds cleanly into `RiskScoringEngine`.

- **PR-090**: `Build static URL analyzer unit test suite`
  - **Issue / Task**: `ISSUE-090` / `TASK-090` | **Branch**: `test/task-090-url-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Cover extraction, mismatches, homographs, shorteners, typosquatting, and defanging.
  - **Target Changes**: `tests/unit/test_url_analyzer.py`.
  - **Tests**: `pytest tests/unit/test_url_analyzer.py -v`.
  - **Review Checklist**: Offline execution (`tldextract` snapshot mode).
  - **Acceptance Criteria**: All URL analyzer tests pass.

---

## Stage 10: Risk Scoring (`PR-091` – `PR-100`)

- **PR-091**: `Design weighted multi-signal risk scoring model`
  - **Issue / Task**: `ISSUE-091` / `TASK-091` | **Branch**: `feat/task-091-risk-weights` | **Status**: `Pending GitHub PR`
  - **Description**: Combine ML spam probability, phishing score, URL risk, sender anomalies, and attachment risk into transparent `0..100` composite score.
  - **Target Changes**: `app/services/risk_scorer.py`.
  - **Tests**: Verify bounded score output across minimum and maximum signal vectors.
  - **Review Checklist**: Expose weight breakdown for auditability and explainability.
  - **Acceptance Criteria**: Composite risk reflects multi-domain evidence rather than a single signal.

- **PR-092**: `Implement Safe / Low, Suspicious / Medium, and High Risk tier mapping`
  - **Issue / Task**: `ISSUE-092` / `TASK-092` | **Branch**: `feat/task-092-risk-tiers` | **Status**: `Pending GitHub PR`
  - **Description**: Classify scores into `Safe / Low Risk` (0–29), `Suspicious / Medium Risk` (30–64), and `High Risk / Potential Phishing` (65–100).
  - **Target Changes**: `app/services/risk_scorer.py`.
  - **Tests**: Boundary tests at 29.9, 30.0, 64.9, and 65.0.
  - **Review Checklist**: Exact labels match product UI badges.
  - **Acceptance Criteria**: Deterministic, well-tested tier thresholds.

- **PR-093**: `Separate ML Statistical Confidence from Security Certainty`
  - **Issue / Task**: `ISSUE-093` / `TASK-093` | **Branch**: `feat/task-093-certainty-gap` | **Status**: `Pending GitHub PR`
  - **Description**: Compute `ml_confidence` separately from `security_certainty` (`High`, `Moderate`, `Limited Context`), adding explanatory notes when headers are absent or signals conflict.
  - **Target Changes**: `app/services/risk_scorer.py`.
  - **Tests**: Test conflicting signals (low ML score + malicious credential URL + DMARC fail).
  - **Review Checklist**: Clearly warn users that ML confidence != cryptographic proof of safety.
  - **Acceptance Criteria**: Reports explicitly contrast statistical ML confidence with security certainty.

- **PR-094**: `Add deterministic high-risk override guardrails for critical threats`
  - **Issue / Task**: `ISSUE-094` / `TASK-094` | **Branch**: `feat/task-094-risk-overrides` | **Status**: `Pending GitHub PR`
  - **Description**: Escalate to High Risk when dangerous executable attachments, anchor-spoofed credential traps, or explicit DMARC failures + phishing lures coincide.
  - **Target Changes**: `app/services/risk_scorer.py`.
  - **Tests**: Verify override escalation even when body prose looks short or polite.
  - **Review Checklist**: Document override rules explicitly in reasons list.
  - **Acceptance Criteria**: Zero-day spear-phishing with clean wording cannot slip through as Safe if URL/attachment threats trigger.

- **PR-095**: `Generate human-readable classification reasons and remediation steps`
  - **Issue / Task**: `ISSUE-095` / `TASK-095` | **Branch**: `feat/task-095-explanations` | **Status**: `Pending GitHub PR`
  - **Description**: Produce ordered analyst explanations and defensive recommendations tailored to each triggered threat vector.
  - **Target Changes**: `app/services/risk_scorer.py`.
  - **Tests**: Assert non-empty explanations and remediation steps across all risk tiers.
  - **Review Checklist**: Actionable, non-alarmist security guidance.
  - **Acceptance Criteria**: Users understand *why* an email was flagged and what to do next.

- **PR-096**: `Implement AnalysisOrchestrator coordinating full detection pipeline`
  - **Issue / Task**: `ISSUE-096` / `TASK-096` | **Branch**: `feat/task-096-orchestrator` | **Status**: `Pending GitHub PR`
  - **Description**: Orchestrate parsing, preprocessing, ML prediction, URL analysis, phishing detection, risk scoring, and transactional DB persistence.
  - **Target Changes**: `app/services/analysis_orchestrator.py`.
  - **Tests**: Integration test running text and `.eml` uploads end-to-end into SQLite.
  - **Review Checklist**: Atomic DB commit wraps analysis and all child indicators.
  - **Acceptance Criteria**: Single cohesive entrypoint executes entire inspection pipeline.

- **PR-097**: `Track SHA-256 content fingerprints and per-analysis latency`
  - **Issue / Task**: `ISSUE-097` / `TASK-097` | **Branch**: `feat/task-097-telemetry` | **Status**: `Pending GitHub PR`
  - **Description**: Record `content_sha256` and `processing_ms` for every completed analysis and write `EMAIL_ANALYZED` audit entry.
  - **Target Changes**: `app/services/analysis_orchestrator.py`.
  - **Tests**: Verify positive `processing_ms` and deterministic SHA-256 digest.
  - **Review Checklist**: Never store raw unredacted credentials from email bodies in audit log.
  - **Acceptance Criteria**: Enables latency monitoring and duplicate submission visibility.

- **PR-098**: `Expose POST /api/v1/analysis/text and /eml endpoints`
  - **Issue / Task**: `ISSUE-098` / `TASK-098` | **Branch**: `feat/task-098-analysis-api` | **Status**: `Pending GitHub PR`
  - **Description**: Provide authenticated REST endpoints for pasted email inspection and `.eml` file upload with CSRF and rate-limit protection.
  - **Target Changes**: `app/api/analysis.py`, `app/schemas/analysis.py`.
  - **Tests**: API tests for valid paste, valid `.eml`, empty input (422), and invalid file (400).
  - **Review Checklist**: Strict upload size guard checked before parsing.
  - **Acceptance Criteria**: Returns complete structured analysis payload with `analysis_uuid`.

- **PR-099**: `Expose GET /api/v1/analysis/{uuid} with strict ownership enforcement`
  - **Issue / Task**: `ISSUE-099` / `TASK-099` | **Branch**: `feat/task-099-analysis-detail` | **Status**: `Pending GitHub PR`
  - **Description**: Retrieve complete persisted analysis, URLs, attachments, signals, and ML token attributions for owner or admin.
  - **Target Changes**: `app/api/analysis.py`.
  - **Tests**: Verify User B cannot read User A's analysis (403/404), while Admin can inspect.
  - **Review Checklist**: Enforce ownership at service/query level.
  - **Acceptance Criteria**: Fine-grained authorization protects sensitive email data.

- **PR-100**: `Build risk scoring and orchestrator unit/integration tests`
  - **Issue / Task**: `ISSUE-100` / `TASK-100` | **Branch**: `test/task-100-risk-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Test weighted scoring, confidence vs certainty separation, overrides, and full orchestrator flow.
  - **Target Changes**: `tests/unit/test_risk_scorer.py`, `tests/integration/test_analysis_workflow.py`.
  - **Tests**: `pytest tests/unit/test_risk_scorer.py tests/integration/test_analysis_workflow.py -v`.
  - **Review Checklist**: Cover high, medium, and low risk fixtures.
  - **Acceptance Criteria**: All risk and orchestrator tests pass.

---

## Stage 11: Dashboard Development (`PR-101` – `PR-110`)

- **PR-101**: `Implement DashboardService KPI aggregation queries`
  - **Issue / Task**: `ISSUE-101` / `TASK-101` | **Branch**: `feat/task-101-dashboard-kpis` | **Status**: `Pending GitHub PR`
  - **Description**: Compute total emails analyzed, spam detected, phishing/high-risk detected, and legitimate totals scoped per user.
  - **Target Changes**: `app/services/dashboard_service.py`, `app/schemas/dashboard.py`.
  - **Tests**: Unit/integration tests on mixed DB datasets and empty-user states.
  - **Review Checklist**: Use SQL aggregate queries rather than loading full ORM bodies.
  - **Acceptance Criteria**: KPI numbers reconcile cleanly with `EmailAnalysis` records.

- **PR-102**: `Implement risk distribution aggregation (Low, Medium, High)`
  - **Issue / Task**: `ISSUE-102` / `TASK-102` | **Branch**: `feat/task-102-risk-dist` | **Status**: `Pending GitHub PR`
  - **Description**: Aggregate counts and percentages across `Safe / Low Risk`, `Suspicious / Medium Risk`, and `High Risk / Potential Phishing`.
  - **Target Changes**: `app/services/dashboard_service.py`.
  - **Tests**: Verify percentages sum cleanly and zero-count buckets remain present.
  - **Review Checklist**: Consistent tier labels shared with frontend charts.
  - **Acceptance Criteria**: Donut chart renders all three categories reliably.

- **PR-103**: `Implement 14-day daily detection trend time-series service`
  - **Issue / Task**: `ISSUE-103` / `TASK-103` | **Branch**: `feat/task-103-trend-series` | **Status**: `Pending GitHub PR`
  - **Description**: Generate continuous date buckets over the past 14 days splitting legitimate, spam, and high-risk volumes.
  - **Target Changes**: `app/services/dashboard_service.py`.
  - **Tests**: Verify gap-filling for days with zero analyses.
  - **Review Checklist**: Compatible with both SQLite `date()` and PostgreSQL date truncation.
  - **Acceptance Criteria**: Line/area chart plots unbroken daily trends.

- **PR-104**: `Implement top triggered threat-indicator category statistics`
  - **Issue / Task**: `ISSUE-104` / `TASK-104` | **Branch**: `feat/task-104-threat-stats` | **Status**: `Pending GitHub PR`
  - **Description**: Aggregate top threat categories from `ThreatSignal` (urgency, credential harvest, URL spoofing, sender auth).
  - **Target Changes**: `app/services/dashboard_service.py`.
  - **Tests**: Verify ordering by frequency descending.
  - **Review Checklist**: Scope queries to user's own analyses unless admin global view requested.
  - **Acceptance Criteria**: Bar chart reflects genuine triggered threat vectors.

- **PR-105**: `Implement recent analysis history feed for dashboard`
  - **Issue / Task**: `ISSUE-105` / `TASK-105` | **Branch**: `feat/task-105-recent-feed` | **Status**: `Pending GitHub PR`
  - **Description**: Fetch the most recent 10 analyzed emails with sender, subject, risk level, composite score, and report link.
  - **Target Changes**: `app/services/dashboard_service.py`.
  - **Tests**: Verify descending timestamp order and bounded limit.
  - **Review Checklist**: Escape/truncate long subject lines safely.
  - **Acceptance Criteria**: Recent history table updates immediately after new email scans.

- **PR-106**: `Expose GET /api/v1/dashboard/summary REST endpoint`
  - **Issue / Task**: `ISSUE-106` / `TASK-106` | **Branch**: `feat/task-106-dashboard-api` | **Status**: `Pending GitHub PR`
  - **Description**: Serve combined KPIs, risk breakdown, trend series, threat stats, and recent history for authenticated users.
  - **Target Changes**: `app/api/dashboard.py`.
  - **Tests**: Test authenticated 200 JSON payload and unauthenticated 401 guard.
  - **Review Checklist**: Clean Pydantic response serialization.
  - **Acceptance Criteria**: Single fast API call hydrates interactive dashboard charts.

- **PR-107**: `Build dashboard.html layout with KPI cards and chart canvases`
  - **Issue / Task**: `ISSUE-107` / `TASK-107` | **Branch**: `feat/task-107-dashboard-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Render Bootstrap 5 cybersecurity cards, risk distribution badges, recent scans table, and Chart.js placeholders.
  - **Target Changes**: `app/templates/dashboard.html`.
  - **Tests**: Assert authenticated `/dashboard` renders 200 with expected widgets.
  - **Review Checklist**: Responsive grid stacks cleanly on mobile/tablet breakpoints.
  - **Acceptance Criteria**: Dashboard feels like a polished security operations console.

- **PR-108**: `Build dashboard.js with theme-synchronized Chart.js visualizations`
  - **Issue / Task**: `ISSUE-108` / `TASK-108` | **Branch**: `feat/task-108-dashboard-js` | **Status**: `Pending GitHub PR`
  - **Description**: Render interactive risk donut, 14-day trend line, and threat category bar charts that redraw on dark/light toggle.
  - **Target Changes**: `app/static/js/dashboard.js`.
  - **Tests**: Verify JS syntax and non-empty container checks when canvas empty.
  - **Review Checklist**: Cleanly destroy/re-create Chart instances on theme switch to avoid canvas overlap.
  - **Acceptance Criteria**: Charts update dynamically without console errors.

- **PR-109**: `Add onboarding empty-state guidance and quick-scan links`
  - **Issue / Task**: `ISSUE-109` / `TASK-109` | **Branch**: `feat/task-109-empty-state` | **Status**: `Pending GitHub PR`
  - **Description**: Display helpful getting-started prompts and sample `.eml` quick tips when a user has 0 analyzed emails.
  - **Target Changes**: `app/templates/dashboard.html`.
  - **Tests**: Test fresh user dashboard render.
  - **Review Checklist**: Zero broken chart states on empty metrics.
  - **Acceptance Criteria**: New users immediately see clear next actions.

- **PR-110**: `Add dashboard API and aggregation tests`
  - **Issue / Task**: `ISSUE-110` / `TASK-110` | **Branch**: `test/task-110-dashboard-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Verify KPI totals, isolation between users, and trend calculations via pytest.
  - **Target Changes**: `tests/api/test_api_dashboard_reports.py`.
  - **Tests**: `pytest tests/api/test_api_dashboard_reports.py -v`.
  - **Review Checklist**: Test both empty and populated accounts.
  - **Acceptance Criteria**: Dashboard endpoints and totals verified 100%.

---

## Stage 12: Frontend Integration (`PR-111` – `PR-120`)

- **PR-111**: `Implement Dark and Light cybersecurity theme CSS tokens and switcher`
  - **Issue / Task**: `ISSUE-111` / `TASK-111` | **Branch**: `feat/task-111-theme-system` | **Status**: `Pending GitHub PR`
  - **Description**: Build `theme.css`, `app.css`, and `theme.js` with persistent localStorage dark/light palette switching and smooth transitions.
  - **Target Changes**: `app/static/css/theme.css`, `app/static/css/app.css`, `app/static/js/theme.js`.
  - **Tests**: Verify theme CSS files serve 200 and toggle applies `data-theme` attribute cleanly.
  - **Review Checklist**: High WCAG contrast in both dark (`#0b1120`) and light (`#f8fafc`) modes.
  - **Acceptance Criteria**: Theme preference persists across reloads and page navigation.

- **PR-112**: `Build base.html shell with sidebar navigation, topbar, and toast alerts`
  - **Issue / Task**: `ISSUE-112` / `TASK-112` | **Branch**: `feat/task-112-base-layout` | **Status**: `Pending GitHub PR`
  - **Description**: Implement collapsible sidebar navigation, user role badge, theme toggle, loading overlay, and alert partials.
  - **Target Changes**: `app/templates/base.html`, `app/templates/partials/sidebar.html`, `app/templates/partials/navbar.html`, `app/templates/partials/footer.html`, `app/templates/partials/alerts.html`.
  - **Tests**: Verify authenticated vs guest navigation states across pages.
  - **Review Checklist**: Sidebar highlights current route cleanly.
  - **Acceptance Criteria**: Uniform SaaS layout shared across all 12 pages.

- **PR-113**: `Build public SaaS Landing Page (landing.html)`
  - **Issue / Task**: `ISSUE-113` / `TASK-113` | **Branch**: `feat/task-113-landing-page` | **Status**: `Pending GitHub PR`
  - **Description**: Design executive cybersecurity landing page explaining detection engines, confidence vs certainty model, and CTA workflows.
  - **Target Changes**: `app/templates/landing.html`, `app/web/pages.py`.
  - **Tests**: `GET /` returns 200 with links to Login, Register, About, and Contact.
  - **Review Checklist**: Never display fabricated accuracy numbers in marketing copy.
  - **Acceptance Criteria**: Landing page cleanly introduces product architecture and workflows.

- **PR-114**: `Build Login and Registration UI pages (login.html, register.html)`
  - **Issue / Task**: `ISSUE-114` / `TASK-114` | **Branch**: `feat/task-114-auth-pages` | **Status**: `Pending GitHub PR`
  - **Description**: Implement accessible forms with password strength hints, inline validation errors, and CSRF token fields.
  - **Target Changes**: `app/templates/login.html`, `app/templates/register.html`.
  - **Tests**: Verify form renders with CSRF token and processes valid/invalid posts cleanly.
  - **Review Checklist**: No password pre-fill or sensitive query parameters.
  - **Acceptance Criteria**: Complete registration/login UX with clear user feedback.

- **PR-115**: `Build interactive Email Analysis Page (analyze.html)`
  - **Issue / Task**: `ISSUE-115` / `TASK-115` | **Branch**: `feat/task-115-analyze-page` | **Status**: `Pending GitHub PR`
  - **Description**: Support raw email paste, optional header fields, and drag-and-drop `.eml` upload with live spinner and instant result preview.
  - **Target Changes**: `app/templates/analyze.html`, `app/static/js/analyzer.js`.
  - **Tests**: Verify page load and JS submission integration with `/api/v1/analysis/*`.
  - **Review Checklist**: Enforce client-side 5 MB sanity check matching server guardrails.
  - **Acceptance Criteria**: Users submit pasted emails or `.eml` files seamlessly.

- **PR-116**: `Build Spam Detection Results & Model Metrics Page (spam_results.html)`
  - **Issue / Task**: `ISSUE-116` / `TASK-116` | **Branch**: `feat/task-116-spam-results-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Display latest/selected spam classification, top contributing TF-IDF tokens, and real Naive Bayes / Logistic Regression / Random Forest metrics comparison.
  - **Target Changes**: `app/templates/spam_results.html`, `app/static/js/spam_metrics.js`, `app/api/ml.py`.
  - **Tests**: Verify metrics match real `ModelRegistryRecord` / manifest values.
  - **Review Checklist**: Clearly note when models need training if unseeded.
  - **Acceptance Criteria**: Interactive model comparison charts and confusion matrix render cleanly.

- **PR-117**: `Build Phishing Analysis Deep-Dive Page (phishing_analysis.html)`
  - **Issue / Task**: `ISSUE-117` / `TASK-117` | **Branch**: `feat/task-117-phishing-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Present SPF/DKIM/DMARC auth badges, sender mismatch diagnostics, social-engineering cues, defanged URL table, and attachment metadata table.
  - **Target Changes**: `app/templates/phishing_analysis.html`.
  - **Tests**: Assert defanged URLs render strictly as plain text/code, never active links.
  - **Review Checklist**: Clear visual separation between statistical confidence and security certainty.
  - **Acceptance Criteria**: Security analysts get full forensic context on a dedicated view.

- **PR-118**: `Build About and Contact Pages integrated with Contact API`
  - **Issue / Task**: `ISSUE-118` / `TASK-118` | **Branch**: `feat/task-118-about-contact` | **Status**: `Pending GitHub PR`
  - **Description**: Create `about.html` (architecture, methodology, datasets) and `contact.html` posting inquiries to `/api/v1/contact`.
  - **Target Changes**: `app/templates/about.html`, `app/templates/contact.html`, `app/api/contact.py`, `app/services/contact_service.py`, `app/schemas/contact.py`.
  - **Tests**: Test valid contact submission, invalid email 422, and DB persistence.
  - **Review Checklist**: Rate-limit contact submissions and sanitize message text.
  - **Acceptance Criteria**: Both public informational pages operate cleanly.

- **PR-119**: `Build unified frontend API client with CSRF and toast notifications`
  - **Issue / Task**: `ISSUE-119` / `TASK-119` | **Branch**: `feat/task-119-api-client` | **Status**: `Pending GitHub PR`
  - **Description**: Centralize `fetch` error handling, automatic `X-CSRF-Token` injection, and loading state helpers in `api_client.js`.
  - **Target Changes**: `app/static/js/api_client.js`.
  - **Tests**: Inspect DOM alert rendering and consistent error parsing.
  - **Review Checklist**: Never swallow 401/403/429 messages silently.
  - **Acceptance Criteria**: All interactive frontend views share resilient request helpers.

- **PR-120**: `Verify all 12 web pages end-to-end across guest and authenticated flows`
  - **Issue / Task**: `ISSUE-120` / `TASK-120` | **Branch**: `test/task-120-web-pages` | **Status**: `Pending GitHub PR`
  - **Description**: Add integration tests verifying HTTP status, template markers, and auth redirects across all 12 pages.
  - **Target Changes**: `tests/integration/test_web_pages.py`.
  - **Tests**: `pytest tests/integration/test_web_pages.py -v`.
  - **Review Checklist**: Verify unauthenticated access to protected pages redirects to `/login`.
  - **Acceptance Criteria**: Every single one of the 12 required pages renders cleanly.

---

## Stage 13: Reporting (`PR-121` – `PR-130`)

- **PR-121**: `Implement paginated analysis history filtering in ReportService`
  - **Issue / Task**: `ISSUE-121` / `TASK-121` | **Branch**: `feat/task-121-history-query` | **Status**: `Pending GitHub PR`
  - **Description**: Support filtering by risk level, ML prediction, source type, date range, and subject/sender search query.
  - **Target Changes**: `app/services/report_service.py`, `app/schemas/report.py`.
  - **Tests**: Test multi-filter combinations and pagination boundaries.
  - **Review Checklist**: Enforce strict `user_id` ownership filtering for standard users.
  - **Acceptance Criteria**: History search returns accurate slices quickly.

- **PR-122**: `Implement individual email analysis report assembler`
  - **Issue / Task**: `ISSUE-122` / `TASK-122` | **Branch**: `feat/task-122-single-report` | **Status**: `Pending GitHub PR`
  - **Description**: Assemble full evidence payload (headers, ML probability vs confidence, security certainty, URLs, attachments, signals, guidance).
  - **Target Changes**: `app/services/report_service.py`.
  - **Tests**: Verify missing UUID raises 404 and unauthorized user raises 403.
  - **Review Checklist**: Defang all URLs inside report structures.
  - **Acceptance Criteria**: Individual reports tell a clear, auditable forensic story.

- **PR-123**: `Implement CSV report exporter with formula-injection neutralization`
  - **Issue / Task**: `ISSUE-123` / `TASK-123` | **Branch**: `feat/task-123-csv-export` | **Status**: `Pending GitHub PR`
  - **Description**: Stream RFC 4180 CSV reports escaping leading `=`, `+`, `-`, `@`, `\t`, `\r` characters to neutralize Excel/Sheets formula injection.
  - **Target Changes**: `app/services/report_service.py`, `app/security/sanitizer.py`.
  - **Tests**: Verify malicious subject `=CMD|'/C calc'!A0` is safely prefixed when exported.
  - **Review Checklist**: Set `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
  - **Acceptance Criteria**: CSV exports open safely in spreadsheet software.

- **PR-124**: `Implement JSON evidence bundle export for individual analyses`
  - **Issue / Task**: `ISSUE-124` / `TASK-124` | **Branch**: `feat/task-124-json-export` | **Status**: `Pending GitHub PR`
  - **Description**: Allow analysts to download a structured JSON forensic bundle for any owned analysis report.
  - **Target Changes**: `app/services/report_service.py`.
  - **Tests**: Validate downloadable JSON schema and attachment header.
  - **Review Checklist**: Exclude internal DB integer secrets if unneeded; keep UUIDs clean.
  - **Acceptance Criteria**: JSON export facilitates automated SOC ticket handoff.

- **PR-125**: `Expose reporting REST API endpoints and deletion control`
  - **Issue / Task**: `ISSUE-125` / `TASK-125` | **Branch**: `feat/task-125-reports-api` | **Status**: `Pending GitHub PR`
  - **Description**: Expose `/api/v1/reports`, `/api/v1/reports/{uuid}`, `/api/v1/reports/export/csv`, `/api/v1/reports/{uuid}/export/json`, and `DELETE /{uuid}`.
  - **Target Changes**: `app/api/reports.py`.
  - **Tests**: Verify ownership check on delete and export endpoints.
  - **Review Checklist**: Require CSRF validation on `DELETE`.
  - **Acceptance Criteria**: Complete REST reporting API ready for UI and external clients.

- **PR-126**: `Build Analysis History Page (history.html)`
  - **Issue / Task**: `ISSUE-126` / `TASK-126` | **Branch**: `feat/task-126-history-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Render filterable history table with risk badges, pagination, inspect links, CSV export button, and delete confirmation.
  - **Target Changes**: `app/templates/history.html`.
  - **Tests**: Verify query filters persist across pagination links.
  - **Review Checklist**: Safe HTML escaping of email subjects and senders.
  - **Acceptance Criteria**: Users browse and manage historical scans effortlessly.

- **PR-127**: `Build Reports Page (reports.html) with printable forensic report view`
  - **Issue / Task**: `ISSUE-127` / `TASK-127` | **Branch**: `feat/task-127-reports-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Provide report selector, executive summary card, confidence vs certainty gauge, indicator breakdown, and CSV/JSON export controls.
  - **Target Changes**: `app/templates/reports.html`.
  - **Tests**: Test `/reports` with and without `?analysis_uuid=...` parameter.
  - **Review Checklist**: Print-friendly styling hides sidebar cleanly.
  - **Acceptance Criteria**: Analysts review and export individual or aggregate reports easily.

- **PR-128**: `Build history_reports.js for interactive filtering and downloads`
  - **Issue / Task**: `ISSUE-128` / `TASK-128` | **Branch**: `feat/task-128-reports-js` | **Status**: `Pending GitHub PR`
  - **Description**: Handle filter form submissions, async report deletion with CSRF header, and safe CSV/JSON downloads.
  - **Target Changes**: `app/static/js/history_reports.js`.
  - **Tests**: Verify confirmation modal prevents accidental deletions.
  - **Review Checklist**: Clean error toast feedback on network failures.
  - **Acceptance Criteria**: Smooth UI interaction on history and report pages.

- **PR-129**: `Log report exports and deletions in AuditLog`
  - **Issue / Task**: `ISSUE-129` / `TASK-129` | **Branch**: `feat/task-129-report-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Record `REPORT_EXPORTED_CSV`, `REPORT_EXPORTED_JSON`, and `ANALYSIS_DELETED` events with actor and target UUID.
  - **Target Changes**: `app/services/report_service.py`.
  - **Tests**: Assert audit entries written after export and delete API calls.
  - **Review Checklist**: Audit deletion remains persisted even after analysis row is removed.
  - **Acceptance Criteria**: Full compliance trail for data export and deletion.

- **PR-130**: `Add reporting and CSV export integration/API tests`
  - **Issue / Task**: `ISSUE-130` / `TASK-130` | **Branch**: `test/task-130-report-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Verify filtering, user isolation, CSV injection mitigation, and audit logging.
  - **Target Changes**: `tests/integration/test_reports_export.py`.
  - **Tests**: `pytest tests/integration/test_reports_export.py -v`.
  - **Review Checklist**: Check RFC 4180 CSV parsing of exported stream.
  - **Acceptance Criteria**: All reporting tests pass.

---

## Stage 14: Admin Functionality (`PR-131` – `PR-140`)

- **PR-131**: `Implement AdminService user management and safety guards`
  - **Issue / Task**: `ISSUE-131` / `TASK-131` | **Branch**: `feat/task-131-admin-users` | **Status**: `Pending GitHub PR`
  - **Description**: List users, toggle active/suspended status, promote/demote roles, and prevent self-lockout or removing the final active admin.
  - **Target Changes**: `app/services/admin_service.py`, `app/schemas/admin.py`.
  - **Tests**: Unit tests verifying last-admin protection and self-deactivation refusal.
  - **Review Checklist**: Log every role/status modification to `AuditLog`.
  - **Acceptance Criteria**: Safe, auditable user governance.

- **PR-132**: `Implement model registry inspection and active model selection`
  - **Issue / Task**: `ISSUE-132` / `TASK-132` | **Branch**: `feat/task-132-admin-models` | **Status**: `Pending GitHub PR`
  - **Description**: Display registered ML models, metrics, SHA-256 hashes, and allow admins to switch active spam classifier cleanly.
  - **Target Changes**: `app/services/admin_service.py`, `app/ml/registry.py`.
  - **Tests**: Verify switching active model reloads predictor and updates DB `is_active` flag atomically.
  - **Review Checklist**: Reject activation if model artifact fails SHA-256 check.
  - **Acceptance Criteria**: Admins inspect and govern ML models from the UI/API.

- **PR-133**: `Implement global detection history and audit log viewer`
  - **Issue / Task**: `ISSUE-133` / `TASK-133` | **Branch**: `feat/task-133-admin-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Provide system-wide paginated detection stream and audit event log filterable by action and status.
  - **Target Changes**: `app/services/admin_service.py`.
  - **Tests**: Verify admin sees cross-user detections without leaking password hashes.
  - **Review Checklist**: Enforce pagination cap (`<=100` rows per page).
  - **Acceptance Criteria**: Security administrators have full operational visibility.

- **PR-134**: `Implement contact inquiry triage management`
  - **Issue / Task**: `ISSUE-134` / `TASK-134` | **Branch**: `feat/task-134-admin-contacts` | **Status**: `Pending GitHub PR`
  - **Description**: Allow admins to review submitted contact messages and transition status (`open` -> `in_review` -> `resolved`).
  - **Target Changes**: `app/services/admin_service.py`.
  - **Tests**: Verify invalid status transitions return 422.
  - **Review Checklist**: Record triage actions in audit log.
  - **Acceptance Criteria**: Contact inquiries form an actionable inbox inside Admin Dashboard.

- **PR-135**: `Implement application monitoring snapshot service`
  - **Issue / Task**: `ISSUE-135` / `TASK-135` | **Branch**: `feat/task-135-admin-monitoring` | **Status**: `Pending GitHub PR`
  - **Description**: Surface server uptime, DB table counts, average `processing_ms`, active ML model status, and rate-limiter stats.
  - **Target Changes**: `app/services/admin_service.py`.
  - **Tests**: Verify monitoring metrics calculate real values from DB/runtime.
  - **Review Checklist**: Never expose secret environment values in monitoring snapshot.
  - **Acceptance Criteria**: Live operational health metrics display accurately.

- **PR-136**: `Expose /api/v1/admin/* endpoints guarded by require_admin`
  - **Issue / Task**: `ISSUE-136` / `TASK-136` | **Branch**: `feat/task-136-admin-api` | **Status**: `Pending GitHub PR`
  - **Description**: Wire REST endpoints for users, global detections, model management, audit logs, monitoring, and contact triage.
  - **Target Changes**: `app/api/admin.py`.
  - **Tests**: Assert standard users receive 403 Forbidden across every `/admin/*` endpoint.
  - **Review Checklist**: Validate CSRF token on all mutating admin PATCH/POST endpoints.
  - **Acceptance Criteria**: Strictly RBAC-protected admin API surface.

- **PR-137**: `Build Admin Dashboard Page (admin.html)`
  - **Issue / Task**: `ISSUE-137` / `TASK-137` | **Branch**: `feat/task-137-admin-ui` | **Status**: `Pending GitHub PR`
  - **Description**: Create tabbed Admin Operations Console for system telemetry, user governance, ML model comparison, global detections, audit logs, and contact triage.
  - **Target Changes**: `app/templates/admin.html`.
  - **Tests**: Assert admin gets 200 and non-admin gets 403 on `/admin`.
  - **Review Checklist**: Confirmation prompts before suspending users or switching models.
  - **Acceptance Criteria**: Clean, high-density admin governance dashboard.

- **PR-138**: `Build admin.js for interactive admin controls`
  - **Issue / Task**: `ISSUE-138` / `TASK-138` | **Branch**: `feat/task-138-admin-js` | **Status**: `Pending GitHub PR`
  - **Description**: Wire async buttons for user activation/role toggles, model activation, and contact status updates with toast alerts.
  - **Target Changes**: `app/static/js/admin.js`.
  - **Tests**: Verify CSRF header transmission and row state refresh.
  - **Review Checklist**: Disable buttons during in-flight requests to prevent double submits.
  - **Acceptance Criteria**: Admin workflows operate smoothly without full-page flicker.

- **PR-139**: `Create scripts/seed_data.py CLI for admin bootstrap and safe sample seeding`
  - **Issue / Task**: `ISSUE-139` / `TASK-139` | **Branch**: `feat/task-139-seed-cli` | **Status**: `Pending GitHub PR`
  - **Description**: Provide idempotent CLI creating initial admin account (from env vars) and running sample `.eml` analyses through real engines.
  - **Target Changes**: `scripts/seed_data.py`.
  - **Tests**: Run script twice to verify idempotency.
  - **Review Checklist**: Sample analyses must execute the actual detection pipeline rather than inserting hardcoded results.
  - **Acceptance Criteria**: Fresh environment boots into an immediately inspectable demo state cleanly.

- **PR-140**: `Build admin workflow integration and RBAC tests`
  - **Issue / Task**: `ISSUE-140` / `TASK-140` | **Branch**: `test/task-140-admin-tests` | **Status**: `Pending GitHub PR`
  - **Description**: Test user role toggling, last-admin guard, monitoring snapshot, contact triage, and non-admin denial.
  - **Target Changes**: `tests/integration/test_admin_workflow.py`, `tests/api/test_api_admin_ml.py`.
  - **Tests**: `pytest tests/integration/test_admin_workflow.py tests/api/test_api_admin_ml.py -v`.
  - **Review Checklist**: Cover every admin endpoint authorization matrix.
  - **Acceptance Criteria**: All admin tests pass.

---

## Stage 15: Security Improvements (`PR-141` – `PR-150`)

- **PR-141**: `Audit templates and JS DOM sinks for stored XSS prevention`
  - **Issue / Task**: `ISSUE-141` / `TASK-141` | **Branch**: `sec/task-141-xss-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Ensure Jinja2 autoescaping and JS `textContent` usage (avoiding raw `innerHTML` on untrusted email fields).
  - **Target Changes**: `app/templates/*.html`, `app/static/js/*.js`.
  - **Tests**: Submit `<script>alert(1)</script>` and `<img onerror=...>` in email subject/sender and verify escaped output.
  - **Review Checklist**: Zero `|safe` filters on user/email fields.
  - **Acceptance Criteria**: Stored XSS test cases render harmlessly as literal text.

- **PR-142**: `Verify parameterized SQLAlchemy ORM queries against SQL injection`
  - **Issue / Task**: `ISSUE-142` / `TASK-142` | **Branch**: `sec/task-142-sqli-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Confirm all search/filter queries use bound SQLAlchemy expressions (`ilike`, `eq`) with zero string interpolation.
  - **Target Changes**: `app/services/report_service.py`, `app/services/admin_service.py`.
  - **Tests**: Send SQLi strings (`' OR 1=1 --`, `'; DROP TABLE users;--`) to search filters.
  - **Review Checklist**: Escape SQL LIKE wildcards (`%`, `_`) in user search inputs.
  - **Acceptance Criteria**: SQL injection inputs are treated strictly as literal search text.

- **PR-143**: `Harden CSV formula-injection escaping across edge whitespace prefixes`
  - **Issue / Task**: `ISSUE-143` / `TASK-143` | **Branch**: `sec/task-143-csv-hardening` | **Status**: `Pending GitHub PR`
  - **Description**: Escape leading formula triggers even when preceded by spaces, tabs, or carriage returns.
  - **Target Changes**: `app/security/sanitizer.py`.
  - **Tests**: Test `=HYPERLINK(...)`, `\t+1+1`, `\r@SUM(...)`, `-2+3`.
  - **Review Checklist**: Preserve benign normal email subjects unchanged.
  - **Acceptance Criteria**: Spreadsheet formula injection payloads are reliably neutralized.

- **PR-144**: `Harden .eml upload validation against disguised binary files`
  - **Issue / Task**: `ISSUE-144` / `TASK-144` | **Branch**: `sec/task-144-upload-hardening` | **Status**: `Pending GitHub PR`
  - **Description**: Reject null-byte binary headers, PE (`MZ`), ELF, PDF, and ZIP magic bytes uploaded as `.eml`.
  - **Target Changes**: `app/security/upload_guard.py`.
  - **Tests**: Upload fake `.eml` containing `MZ\x90\x00` or `%PDF-1.7` and assert 400 rejection.
  - **Review Checklist**: Enforce strict maximum byte size before buffering entire upload.
  - **Acceptance Criteria**: Binary payloads disguised as `.eml` are blocked immediately.

- **PR-145**: `Verify strict CSRF protection across mutating API and web routes`
  - **Issue / Task**: `ISSUE-145` / `TASK-145` | **Branch**: `sec/task-145-csrf-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Ensure authenticated cookie-backed POST/PATCH/DELETE endpoints reject requests lacking valid matching `X-CSRF-Token` or form token.
  - **Target Changes**: `app/api/deps.py`, `app/api/*.py`, `app/web/pages.py`.
  - **Tests**: Send cookie-authenticated state-changing requests without CSRF token and expect 403.
  - **Review Checklist**: Keep CSRF tokens bound to user session nonce.
  - **Acceptance Criteria**: Cross-site request forgery attempts fail deterministically.

- **PR-146**: `Add timing-safe dummy Argon2 verification on unknown usernames`
  - **Issue / Task**: `ISSUE-146` / `TASK-146` | **Branch**: `sec/task-146-timing-safe-auth` | **Status**: `Pending GitHub PR`
  - **Description**: Run a constant precomputed Argon2 verify when user lookup returns `None` to eliminate username timing side-channels.
  - **Target Changes**: `app/services/auth_service.py`, `app/security/password.py`.
  - **Tests**: Verify invalid-username and invalid-password flows execute comparable work.
  - **Review Checklist**: Never leak distinct failure reason (`user not found` vs `wrong password`).
  - **Acceptance Criteria**: Login error responses and timing resist user enumeration.

- **PR-147**: `Enforce strict CSP and zero outbound network triggers in security headers`
  - **Issue / Task**: `ISSUE-147` / `TASK-147` | **Branch**: `sec/task-147-csp-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Verify `Content-Security-Policy` locks down `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'none'`.
  - **Target Changes**: `app/main.py`.
  - **Tests**: Assert CSP directives in HTTP headers across web and API routes.
  - **Review Checklist**: Ensure Swagger UI `/docs` remains usable or carries appropriate relaxed scope only on `/docs`.
  - **Acceptance Criteria**: Hardened CSP protects app without breaking Bootstrap/Chart.js/OpenAPI docs.

- **PR-148**: `Validate non-default cryptographic secrets in production config mode`
  - **Issue / Task**: `ISSUE-148` / `TASK-148` | **Branch**: `sec/task-148-secret-guard` | **Status**: `Pending GitHub PR`
  - **Description**: Fail fast or emit critical security error when `APP_ENV=production` runs with placeholder `.env.example` secrets.
  - **Target Changes**: `app/config.py`.
  - **Tests**: Unit test instantiating `Settings(APP_ENV="production", SECRET_KEY="replace-with...")`.
  - **Review Checklist**: Allow test/dev local overrides seamlessly while guarding production.
  - **Acceptance Criteria**: Misconfigured production secrets are caught at boot time.

- **PR-149**: `Verify credential and token redaction in application logging`
  - **Issue / Task**: `ISSUE-149` / `TASK-149` | **Branch**: `sec/task-149-log-redaction` | **Status**: `Pending GitHub PR`
  - **Description**: Filter sensitive patterns (`password`, `secret`, `cookie`, `csrf_token`, `espd_session`) in custom `logging.Filter`.
  - **Target Changes**: `app/logging_config.py`.
  - **Tests**: Emit log records containing mock secrets and assert `[REDACTED]` replacement.
  - **Review Checklist**: Apply filter to both console and file handlers.
  - **Acceptance Criteria**: Log files never retain credentials or session cookies.

- **PR-150**: `Build dedicated security hardening API test suite`
  - **Issue / Task**: `ISSUE-150` / `TASK-150` | **Branch**: `test/task-150-security-suite` | **Status**: `Pending GitHub PR`
  - **Description**: Consolidate XSS, SQLi, CSRF, path-traversal, upload-spoof, rate-limit, and header tests into `tests/api/test_security_hardening.py`.
  - **Target Changes**: `tests/api/test_security_hardening.py`.
  - **Tests**: `pytest tests/api/test_security_hardening.py -v`.
  - **Review Checklist**: Every OWASP Top-10 control implemented has a regression test.
  - **Acceptance Criteria**: 100% pass across all security regression tests.

---

## Stage 16: Testing (`PR-151` – `PR-160`)

- **PR-151**: `Configure isolated Pytest fixtures and TestClient factory in conftest.py`
  - **Issue / Task**: `ISSUE-151` / `TASK-151` | **Branch**: `test/task-151-conftest` | **Status**: `Pending GitHub PR`
  - **Description**: Provide function-scoped temporary SQLite databases, authenticated user/admin clients, and synthetic trained model fixtures.
  - **Target Changes**: `tests/conftest.py`.
  - **Tests**: Verify zero state leakage between test modules.
  - **Review Checklist**: Disable rate limiter interference or tune explicitly per rate-limit test.
  - **Acceptance Criteria**: Fast, deterministic test execution under `pytest -v`.

- **PR-152**: `Expand unit tests for app/security/* primitives`
  - **Issue / Task**: `ISSUE-152` / `TASK-152` | **Branch**: `test/task-152-security-unit` | **Status**: `Pending GitHub PR`
  - **Description**: Cover Argon2 hashing, session tampering, CSRF timing checks, upload limits, rate limiter pruning, and sanitization.
  - **Target Changes**: `tests/unit/test_security.py`.
  - **Tests**: `pytest tests/unit/test_security.py -v`.
  - **Review Checklist**: Test edge boundaries and exception messages.
  - **Acceptance Criteria**: Full unit coverage on security layer.

- **PR-153**: `Expand unit tests for email parser edge cases`
  - **Issue / Task**: `ISSUE-153` / `TASK-153` | **Branch**: `test/task-153-parser-unit` | **Status**: `Pending GitHub PR`
  - **Description**: Test malformed MIME headers, nested attachments, double extensions, entropy calculation, and encoded subjects.
  - **Target Changes**: `tests/unit/test_email_parser.py`.
  - **Tests**: `pytest tests/unit/test_email_parser.py -v`.
  - **Review Checklist**: Assert attachments are never materialized on disk.
  - **Acceptance Criteria**: Edge-case resilience verified.

- **PR-154**: `Expand unit tests for static URL inspection`
  - **Issue / Task**: `ISSUE-154` / `TASK-154` | **Branch**: `test/task-154-url-unit` | **Status**: `Pending GitHub PR`
  - **Description**: Cover punycode, typosquatting edit distances, `@` userinfo traps, shorteners, anchor mismatches, and defanging.
  - **Target Changes**: `tests/unit/test_url_analyzer.py`.
  - **Tests**: `pytest tests/unit/test_url_analyzer.py -v`.
  - **Review Checklist**: Verify legitimate brand domains do not trigger false positives.
  - **Acceptance Criteria**: URL analyzer precision and recall validated.

- **PR-155**: `Expand unit tests for phishing engine and risk scoring logic`
  - **Issue / Task**: `ISSUE-155` / `TASK-155` | **Branch**: `test/task-155-phish-risk-unit` | **Status**: `Pending GitHub PR`
  - **Description**: Test BEC, urgency, credential traps, sender misalignment, overrides, and confidence vs certainty divergence.
  - **Target Changes**: `tests/unit/test_phishing_detector.py`, `tests/unit/test_risk_scorer.py`.
  - **Tests**: `pytest tests/unit/test_phishing_detector.py tests/unit/test_risk_scorer.py -v`.
  - **Review Checklist**: Assert numeric bounds (`0..100`) on every output field.
  - **Acceptance Criteria**: Scoring behavior deterministic and thoroughly tested.

- **PR-156**: `Expand unit tests for ML cleaning, splitting, training, and inference`
  - **Issue / Task**: `ISSUE-156` / `TASK-156` | **Branch**: `test/task-156-ml-unit` | **Status**: `Pending GitHub PR`
  - **Description**: Test null removal, hash deduplication, leakage checks, model comparison metrics, checksum validation, and inference.
  - **Target Changes**: `tests/unit/test_ml_pipeline.py`.
  - **Tests**: `pytest tests/unit/test_ml_pipeline.py -v`.
  - **Review Checklist**: Confirm tests work cleanly offline using fixture corpus.
  - **Acceptance Criteria**: ML pipeline invariants proven.

- **PR-157**: `Build end-to-end user workflow integration tests`
  - **Issue / Task**: `ISSUE-157` / `TASK-157` | **Branch**: `test/task-157-e2e-integration` | **Status**: `Pending GitHub PR`
  - **Description**: Exercise full lifecycle: register -> login -> analyze `.eml` -> inspect report -> export CSV -> delete -> logout.
  - **Target Changes**: `tests/integration/test_analysis_workflow.py`.
  - **Tests**: `pytest tests/integration/test_analysis_workflow.py -v`.
  - **Review Checklist**: Verify DB state before and after deletion.
  - **Acceptance Criteria**: End-to-end product workflow verified.

- **PR-158**: `Build API schema and error contract test suite`
  - **Issue / Task**: `ISSUE-158` / `TASK-158` | **Branch**: `test/task-158-api-contracts` | **Status**: `Pending GitHub PR`
  - **Description**: Verify every REST endpoint handles valid inputs, 422 Pydantic failures, 404 missing UUIDs, and 401 unauthenticated requests.
  - **Target Changes**: `tests/api/test_api_analysis.py`, `tests/api/test_api_auth.py`.
  - **Tests**: `pytest tests/api/ -v`.
  - **Review Checklist**: Assert consistent JSON error schema.
  - **Acceptance Criteria**: REST API contract fully covered.

- **PR-159**: `Test error handling, rate limit 429, and oversized payload 413 paths`
  - **Issue / Task**: `ISSUE-159` / `TASK-159` | **Branch**: `test/task-159-resilience` | **Status**: `Pending GitHub PR`
  - **Description**: Validate graceful handling of malformed JSON, >5MB `.eml` files, excessive MIME parts, and auth burst throttling.
  - **Target Changes**: `tests/api/test_security_hardening.py`.
  - **Tests**: Assert exact HTTP 413/429/400 codes without unhandled 500 tracebacks.
  - **Review Checklist**: Reset limiter state cleanly after burst tests.
  - **Acceptance Criteria**: System degrades gracefully under abusive requests.

- **PR-160**: `Verify full pytest -v test suite and coverage report`
  - **Issue / Task**: `ISSUE-160` / `TASK-160` | **Branch**: `test/task-160-coverage-pass` | **Status**: `Pending GitHub PR`
  - **Description**: Execute `pytest -v --cov=app` and fix any uncovered edge paths or warnings.
  - **Target Changes**: Test fixes and minor defensive branches if discovered.
  - **Tests**: `pytest -v`.
  - **Review Checklist**: Zero skipped or weakened assertions.
  - **Acceptance Criteria**: Full suite passes cleanly with strong coverage.

---

## Stage 17: Performance Optimization (`PR-161` – `PR-170`)

- **PR-161**: `Cache loaded ML pipeline in thread-safe singleton predictor`
  - **Issue / Task**: `ISSUE-161` / `TASK-161` | **Branch**: `perf/task-161-model-cache` | **Status**: `Pending GitHub PR`
  - **Description**: Avoid disk unpickling per request by caching the active `.joblib` pipeline in memory with RLock reload support.
  - **Target Changes**: `app/ml/predictor.py`.
  - **Tests**: Assert repeat predictions reuse cached estimator instance.
  - **Review Checklist**: Reload cleanly if admin switches active model.
  - **Acceptance Criteria**: Inference latency drops to low milliseconds.

- **PR-162**: `Add composite SQL indexes for history and dashboard queries`
  - **Issue / Task**: `ISSUE-162` / `TASK-162` | **Branch**: `perf/task-162-db-indexes` | **Status**: `Pending GitHub PR`
  - **Description**: Define composite indexes on `(user_id, created_at)` and `(risk_level, created_at)` in `EmailAnalysis`.
  - **Target Changes**: `app/models/analysis.py`.
  - **Tests**: Inspect SQLAlchemy `Index` declarations in table metadata.
  - **Review Checklist**: Compatible with both SQLite and PostgreSQL.
  - **Acceptance Criteria**: User history and dashboard queries avoid full scans.

- **PR-163**: `Use SQL aggregate GROUP BY queries for dashboard statistics`
  - **Issue / Task**: `ISSUE-163` / `TASK-163` | **Branch**: `perf/task-163-sql-aggregates` | **Status**: `Pending GitHub PR`
  - **Description**: Compute KPI counts, risk splits, and threat category rankings directly in SQL instead of Python loops over full records.
  - **Target Changes**: `app/services/dashboard_service.py`, `app/services/admin_service.py`.
  - **Tests**: Verify identical totals with minimal memory overhead.
  - **Review Checklist**: Test empty-table NULL `SUM`/`AVG` handling via `coalesce`.
  - **Acceptance Criteria**: Dashboard scales cleanly to tens of thousands of records.

- **PR-164**: `Precompile all regex patterns at module import time`
  - **Issue / Task**: `ISSUE-164` / `TASK-164` | **Branch**: `perf/task-164-regex-compile` | **Status**: `Pending GitHub PR`
  - **Description**: Move all URL, keyword, phishing cue, and obfuscation regexes to module-level `re.compile(...)` constants.
  - **Target Changes**: `app/services/text_preprocessor.py`, `app/services/url_analyzer.py`, `app/services/phishing_detector.py`.
  - **Tests**: Verify identical detection outputs across unit suites.
  - **Review Checklist**: Guard against catastrophic backtracking regex patterns (ReDoS).
  - **Acceptance Criteria**: Fast linear-time scanning per email.

- **PR-165**: `Bound URL extraction count and BeautifulSoup HTML scan length`
  - **Issue / Task**: `ISSUE-165` / `TASK-165` | **Branch**: `perf/task-165-scan-bounds` | **Status**: `Pending GitHub PR`
  - **Description**: Cap extracted URLs at `MAX_ANALYSIS_URLS` (100) and truncate excessive HTML DOM inputs safely before parsing.
  - **Target Changes**: `app/services/url_analyzer.py`, `app/services/text_preprocessor.py`.
  - **Tests**: Unit test submitting 300 URLs and verifying bounded analysis latency.
  - **Review Checklist**: Report truncation warning transparently if cap reached.
  - **Acceptance Criteria**: Protects worker threads against pathological emails.

- **PR-166**: `Configure HTTP Cache-Control headers for static CSS/JS assets`
  - **Issue / Task**: `ISSUE-166` / `TASK-166` | **Branch**: `perf/task-166-static-cache` | **Status**: `Pending GitHub PR`
  - **Description**: Serve `/static/*` assets cleanly and defer non-blocking JS scripts in `base.html`.
  - **Target Changes**: `app/main.py`, `app/templates/base.html`.
  - **Tests**: Inspect response headers on `/static/css/theme.css`.
  - **Review Checklist**: Keep sensible short/versioned cache TTL for updates.
  - **Acceptance Criteria**: Crisp UI page-load speed across navigation.

- **PR-167**: `Optimize sparse TF-IDF token attribution without dense conversions`
  - **Issue / Task**: `ISSUE-167` / `TASK-167` | **Branch**: `perf/task-167-sparse-explain` | **Status**: `Pending GitHub PR`
  - **Description**: Compute top positive/negative token contributions directly over `csr_matrix.indices` and `.data` without converting full vocabulary to dense arrays.
  - **Target Changes**: `app/ml/predictor.py`.
  - **Tests**: Assert token explanation matches dense reference on sample input.
  - **Review Checklist**: Handle RandomForest feature importance fallback cleanly alongside linear log-odds/coef.
  - **Acceptance Criteria**: Low memory spike during concurrent inference.

- **PR-168**: `Enforce bounded pagination on history, reports, and audit logs`
  - **Issue / Task**: `ISSUE-168` / `TASK-168` | **Branch**: `perf/task-168-pagination-bounds` | **Status**: `Pending GitHub PR`
  - **Description**: Clamp `page_size` (`1..100`) and `page >= 1` across report and admin endpoints.
  - **Target Changes**: `app/services/report_service.py`, `app/services/admin_service.py`.
  - **Tests**: Request `page_size=10000` and verify clamped/validated behavior.
  - **Review Checklist**: Bound CSV export row ceiling sensibly with filter hints.
  - **Acceptance Criteria**: Prevents unbounded `SELECT *` memory spikes.

- **PR-169**: `Periodically prune expired sliding-window rate-limiter buckets`
  - **Issue / Task**: `ISSUE-169` / `TASK-169` | **Branch**: `perf/task-169-limiter-pruning` | **Status**: `Pending GitHub PR`
  - **Description**: Evict stale client keys whose timestamp deque is empty after window expiration.
  - **Target Changes**: `app/security/rate_limiter.py`.
  - **Tests**: Unit test simulating 1,000 unique transient IPs and verifying bucket map shrinks back to 0.
  - **Review Checklist**: Maintain thread safety via lock.
  - **Acceptance Criteria**: Zero unbounded RAM growth in long-running server processes.

- **PR-170**: `Add single-email pipeline latency smoke benchmark test`
  - **Issue / Task**: `ISSUE-170` / `TASK-170` | **Branch**: `test/task-170-perf-smoke` | **Status**: `Pending GitHub PR`
  - **Description**: Assert end-to-end analysis completes cleanly within generous sub-second threshold inside test suite.
  - **Target Changes**: `tests/integration/test_analysis_workflow.py`.
  - **Tests**: `pytest tests/integration/test_analysis_workflow.py -v`.
  - **Review Checklist**: Use realistic threshold avoiding flaky CI slowdowns.
  - **Acceptance Criteria**: Confirms fast interactive analysis performance.

---

## Stage 18: Documentation (`PR-171` – `PR-180`)

- **PR-171**: `Author comprehensive production README.md`
  - **Issue / Task**: `ISSUE-171` / `TASK-171` | **Branch**: `docs/task-171-readme` | **Status**: `Pending GitHub PR`
  - **Description**: Document overview, features, architecture, quickstart, dataset setup, ML training, testing, and repository layout.
  - **Target Changes**: `README.md`.
  - **Tests**: Cross-check every CLI command and path against actual workspace files.
  - **Review Checklist**: Zero inaccurate commands or fabricated benchmark claims.
  - **Acceptance Criteria**: New developers can set up, train, run, and test from `README.md` alone.

- **PR-172**: `Publish complete REST API reference in docs/API_DOCUMENTATION.md`
  - **Issue / Task**: `ISSUE-172` / `TASK-172` | **Branch**: `docs/task-172-api-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Document authentication flow, CSRF header usage, all `/api/v1/*` routes, payloads, and HTTP error codes.
  - **Target Changes**: `docs/API_DOCUMENTATION.md`.
  - **Tests**: Cross-check endpoints against FastAPI `/openapi.json`.
  - **Review Checklist**: Include curl/JSON examples for text and `.eml` endpoints.
  - **Acceptance Criteria**: Exact parity with implemented FastAPI routes.

- **PR-173**: `Document ML pipeline, features, and verified evaluation metrics`
  - **Issue / Task**: `ISSUE-173` / `TASK-173` | **Branch**: `docs/task-173-ml-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Write `docs/ML_PIPELINE.md` covering preprocessing, TF-IDF + lexical fusion, leakage prevention, and real measured metrics.
  - **Target Changes**: `docs/ML_PIPELINE.md`.
  - **Tests**: Cross-check reported metrics directly against `models/model_manifest.json`.
  - **Review Checklist**: Explicitly clarify model confidence vs security certainty.
  - **Acceptance Criteria**: Fully reproducible, honest ML engineering documentation.

- **PR-174**: `Write docs/DATASET_GUIDE.md detailing sources, licenses, and hygiene`
  - **Issue / Task**: `ISSUE-174` / `TASK-174` | **Branch**: `docs/task-174-dataset-guide` | **Status**: `Pending GitHub PR`
  - **Description**: Document SpamAssassin, UCI SMS Spam, and open Phishing Email datasets, license terms, deduplication, and safety precautions.
  - **Target Changes**: `docs/DATASET_GUIDE.md`.
  - **Tests**: Verify URLs and license attributions match `scripts/download_datasets.py`.
  - **Review Checklist**: Include ethical handling note for historical spam URLs.
  - **Acceptance Criteria**: Clear governance and reproducibility guide for training data.

- **PR-175**: `Write docs/SECURITY_DESIGN.md threat model and controls matrix`
  - **Issue / Task**: `ISSUE-175` / `TASK-175` | **Branch**: `docs/task-175-security-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Detail threat actors, untrusted-input mitigations, Argon2id, CSRF, upload limits, URL defanging, and CSV injection defenses.
  - **Target Changes**: `docs/SECURITY_DESIGN.md`.
  - **Tests**: Verify each documented control links to real code modules and tests.
  - **Review Checklist**: Distinguish implemented controls from deployment-level controls (TLS/WAF).
  - **Acceptance Criteria**: Audit-ready application security architecture documentation.

- **PR-176**: `Write docs/TESTING_GUIDE.md covering unit, integration, and security tests`
  - **Issue / Task**: `ISSUE-176` / `TASK-176` | **Branch**: `docs/task-176-testing-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Explain how to run `pytest -v`, marker subsets, coverage reports, and add regression tests.
  - **Target Changes**: `docs/TESTING_GUIDE.md`.
  - **Tests**: Run commands shown in guide and confirm exact match.
  - **Review Checklist**: Document isolated temp DB fixture design.
  - **Acceptance Criteria**: Contributors can execute and extend tests cleanly.

- **PR-177**: `Write docs/DEPLOYMENT.md for local, Docker, and PostgreSQL production`
  - **Issue / Task**: `ISSUE-177` / `TASK-177` | **Branch**: `docs/task-177-deployment-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Cover `.env` generation, PostgreSQL connection strings, Gunicorn/Uvicorn workers, Nginx reverse proxy, and Docker Compose.
  - **Target Changes**: `docs/DEPLOYMENT.md`.
  - **Tests**: Verify env var names match `app/config.py`.
  - **Review Checklist**: Include `COOKIE_SECURE=true` and key-rotation guidance.
  - **Acceptance Criteria**: Clear end-to-end production deployment playbook.

- **PR-178**: `Write docs/GITHUB_WORKFLOW.md for branch, PR, and gh CLI execution`
  - **Issue / Task**: `ISSUE-178` / `TASK-178` | **Branch**: `docs/task-178-github-docs` | **Status**: `Pending GitHub PR`
  - **Description**: Document manual GitHub authorization (`gh auth login`), remote repository creation, pushing branches, and reviewing/merging PRs from the 200-task backlog.
  - **Target Changes**: `docs/GITHUB_WORKFLOW.md`.
  - **Tests**: Verify exact `git` and `gh` commands syntax.
  - **Review Checklist**: Honest distinction between local git history and remote PR state.
  - **Acceptance Criteria**: Clear manual GitHub setup and PR execution guide.

- **PR-179**: `Audit meaningful inline source comments across codebase`
  - **Issue / Task**: `ISSUE-179` / `TASK-179` | **Branch**: `docs/task-179-comment-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Verify >=200 meaningful comments explaining security boundaries, ML decisions, email parsing, and DB operations without fluff.
  - **Target Changes**: Targeted inline comments where non-obvious logic exists.
  - **Tests**: Run `python scripts/project_metrics.py`.
  - **Review Checklist**: Zero filler or repetitive comments.
  - **Acceptance Criteria**: Metrics tool confirms >=200 meaningful comments cleanly.

- **PR-180**: `Update CHANGELOG.md for v1.0.0 release candidate`
  - **Issue / Task**: `ISSUE-180` / `TASK-180` | **Branch**: `docs/task-180-changelog` | **Status**: `Pending GitHub PR`
  - **Description**: Summarize all implemented modules, ML pipelines, security controls, UI pages, and test verification results.
  - **Target Changes**: `CHANGELOG.md`.
  - **Tests**: Verify versions and dates match repository state.
  - **Review Checklist**: Accurately reflect delivered artifacts only.
  - **Acceptance Criteria**: Clean, complete release changelog.

---

## Stage 19: Deployment (`PR-181` – `PR-190`)

- **PR-181**: `Author multi-stage non-root production Dockerfile`
  - **Issue / Task**: `ISSUE-181` / `TASK-181` | **Branch**: `build/task-181-dockerfile` | **Status**: `Pending GitHub PR`
  - **Description**: Build slim Python 3.12+ container running Uvicorn under a dedicated unprivileged user with healthcheck.
  - **Target Changes**: `Dockerfile`, `.dockerignore`.
  - **Tests**: Inspect Dockerfile directives and non-root `USER` setup.
  - **Review Checklist**: Never bake `.env` or `.db` files into container image.
  - **Acceptance Criteria**: Production-ready container definition.

- **PR-182**: `Author docker-compose.yml with PostgreSQL 16 service`
  - **Issue / Task**: `ISSUE-182` / `TASK-182` | **Branch**: `build/task-182-compose` | **Status**: `Pending GitHub PR`
  - **Description**: Orchestrate `web` and `postgres` services with healthcheck dependency, named volumes, and env variables.
  - **Target Changes**: `docker-compose.yml`.
  - **Tests**: Validate YAML structure and PostgreSQL URL alignment with `app/config.py`.
  - **Review Checklist**: No hardcoded production passwords in compose file (parameterized via env).
  - **Acceptance Criteria**: Ready for containerized PostgreSQL deployment.

- **PR-183**: `Verify .env.example parity with Pydantic Settings fields`
  - **Issue / Task**: `ISSUE-183` / `TASK-183` | **Branch**: `build/task-183-env-parity` | **Status**: `Pending GitHub PR`
  - **Description**: Verify every `Settings` field in `app/config.py` has a matching documented default in `.env.example`.
  - **Target Changes**: `.env.example`, `tests/unit/test_config.py`.
  - **Tests**: Unit test parsing `.env.example` keys against `Settings.model_fields`.
  - **Review Checklist**: No stale or undocumented env keys.
  - **Acceptance Criteria**: Automated parity check passes.

- **PR-184**: `Validate PostgreSQL dialect compatibility across ORM queries`
  - **Issue / Task**: `ISSUE-184` / `TASK-184` | **Branch**: `feat/task-184-pg-compat` | **Status**: `Pending GitHub PR`
  - **Description**: Ensure date grouping and SQL aggregates work identically on SQLite and PostgreSQL dialects.
  - **Target Changes**: `app/services/dashboard_service.py`, `app/database.py`.
  - **Tests**: Unit test SQL compilation against `postgresql.dialect()` using SQLAlchemy `.compile()`.
  - **Review Checklist**: Avoid SQLite-specific `strftime` without dialect dispatch.
  - **Acceptance Criteria**: SQL queries compile cleanly for both SQLite and PostgreSQL.

- **PR-185**: `Ensure graceful degraded startup when ML artifacts are absent`
  - **Issue / Task**: `ISSUE-185` / `TASK-185` | **Branch**: `feat/task-185-ml-fallback` | **Status**: `Pending GitHub PR`
  - **Description**: Prevent server boot crash if `models/` has not yet been populated, logging clear instructions and reporting `model_loaded: false` in `/health`.
  - **Target Changes**: `app/ml/predictor.py`, `app/services/analysis_orchestrator.py`.
  - **Tests**: Test analysis fallback warning when model manifest is empty.
  - **Review Checklist**: Never fake a high-confidence ML prediction when no model is loaded; report explicit `"untrained"` / `0.5` neutral notice.
  - **Acceptance Criteria**: Zero fake predictions and resilient startup.

- **PR-186**: `Implement scripts/project_metrics.py for LOC and comment verification`
  - **Issue / Task**: `ISSUE-186` / `TASK-186` | **Branch**: `build/task-186-metrics-script` | **Status**: `Pending GitHub PR`
  - **Description**: Parse Python, HTML, CSS, and JS project source files (excluding `.venv`, `data/`, `models/`) to report meaningful LOC and comment totals.
  - **Target Changes**: `scripts/project_metrics.py`.
  - **Tests**: Run script and validate breakdown per directory/language.
  - **Review Checklist**: Exclude blank lines and pure delimiter lines honestly.
  - **Acceptance Criteria**: Auditable objective metrics reporting.

- **PR-187**: `Audit .gitignore and repository cleanliness`
  - **Issue / Task**: `ISSUE-187` / `TASK-187` | **Branch**: `chore/task-187-repo-hygiene` | **Status**: `Pending GitHub PR`
  - **Description**: Confirm `.venv/`, `*.db`, `.env`, logs, and large downloaded corpora are excluded from Git tracking.
  - **Target Changes**: `.gitignore`.
  - **Tests**: `git status --short` shows clean workspace.
  - **Review Checklist**: Zero secrets or temporary SQLite artifacts staged.
  - **Acceptance Criteria**: Clean repository tree ready for GitHub remote push.

- **PR-188**: `Verify frontend static assets and offline Bootstrap/Chart.js handling`
  - **Issue / Task**: `ISSUE-188` / `TASK-188` | **Branch**: `build/task-188-static-verify` | **Status**: `Pending GitHub PR`
  - **Description**: Ensure local CSS/JS fallback rules work cleanly and all `/static/*` routes return 200.
  - **Target Changes**: `app/static/css/app.css`, `app/templates/base.html`.
  - **Tests**: Test static route resolution via FastAPI TestClient.
  - **Review Checklist**: No broken static URLs or 404 console fetches.
  - **Acceptance Criteria**: All frontend resources resolve cleanly.

- **PR-189**: `Run live Uvicorn smoke verification across core routes`
  - **Issue / Task**: `ISSUE-189` / `TASK-189` | **Branch**: `build/task-189-live-smoke` | **Status**: `Pending GitHub PR`
  - **Description**: Start Uvicorn locally and probe `/`, `/login`, `/register`, `/about`, `/contact`, `/docs`, and `/api/v1/health`.
  - **Target Changes**: Verification execution logs (no fake commits).
  - **Tests**: Live HTTP probe assertions returning HTTP 200.
  - **Review Checklist**: Verify clean server shutdown after smoke probe.
  - **Acceptance Criteria**: Live ASGI server responds cleanly over TCP.

- **PR-190**: `Finalize production secret rotation and backup documentation`
  - **Issue / Task**: `ISSUE-190` / `TASK-190` | **Branch**: `docs/task-190-ops-runbook` | **Status**: `Pending GitHub PR`
  - **Description**: Document DB backup/restore commands, key rotation steps, and log monitoring guidance in `docs/DEPLOYMENT.md`.
  - **Target Changes**: `docs/DEPLOYMENT.md`.
  - **Tests**: Verify documented script names and env vars match codebase.
  - **Review Checklist**: Clear operational checklists.
  - **Acceptance Criteria**: Complete production ops runbook.

---

## Stage 20: Final Quality Assurance (`PR-191` – `PR-200`)

- **PR-191**: `Verify >=5,000 meaningful original application lines of code`
  - **Issue / Task**: `ISSUE-191` / `TASK-191` | **Branch**: `qa/task-191-loc-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Run `scripts/project_metrics.py` across original source tree and verify no duplicate/filler code inflation.
  - **Target Changes**: Verification run + refactoring if any duplication found.
  - **Tests**: `python scripts/project_metrics.py`.
  - **Review Checklist**: Exclude dependencies, generated artifacts, and blank lines.
  - **Acceptance Criteria**: Verified >=5,000 meaningful LOC.

- **PR-192**: `Verify >=200 meaningful explanatory source code comments`
  - **Issue / Task**: `ISSUE-192` / `TASK-192` | **Branch**: `qa/task-192-comment-verify` | **Status**: `Pending GitHub PR`
  - **Description**: Audit comments across Python and JS modules ensuring meaningful coverage of ML, security, parsing, and DB operations.
  - **Target Changes**: Any targeted clarity comments.
  - **Tests**: `python scripts/project_metrics.py`.
  - **Review Checklist**: Comments explain non-obvious *why*, not trivial syntax.
  - **Acceptance Criteria**: Verified >=200 meaningful comments.

- **PR-193**: `Verify serialized ML models, manifest SHA-256, and real evaluation metrics`
  - **Issue / Task**: `ISSUE-193` / `TASK-193` | **Branch**: `qa/task-193-ml-verify` | **Status**: `Pending GitHub PR`
  - **Description**: Confirm trained Naive Bayes, Logistic Regression, and Random Forest artifacts exist with verified checksums and real metrics.
  - **Target Changes**: `models/model_manifest.json` verification.
  - **Tests**: `python -c "from app.ml.registry import verify_manifest; ..."`
  - **Review Checklist**: Zero hardcoded predictions or fabricated numbers.
  - **Acceptance Criteria**: Models pass integrity verification and load cleanly.

- **PR-194**: `Verify all 12 web UI pages in Dark and Light theme configurations`
  - **Issue / Task**: `ISSUE-194` / `TASK-194` | **Branch**: `qa/task-194-ui-verify` | **Status**: `Pending GitHub PR`
  - **Description**: Validate HTML rendering, theme CSS rules, navigation links, and Chart.js configs across all 12 pages.
  - **Target Changes**: `tests/integration/test_web_pages.py` final review.
  - **Tests**: `pytest tests/integration/test_web_pages.py -v`.
  - **Review Checklist**: Responsive layout and consistent cybersecurity design.
  - **Acceptance Criteria**: All 12 pages verified end-to-end.

- **PR-195**: `Verify end-to-end .eml upload -> ML/Phish/Risk -> Report -> CSV export`
  - **Issue / Task**: `ISSUE-195` / `TASK-195` | **Branch**: `qa/task-195-e2e-flow` | **Status**: `Pending GitHub PR`
  - **Description**: Exercise sample `.eml` fixtures through live API pipeline and inspect generated CSV and JSON reports.
  - **Target Changes**: End-to-end integration test assertion.
  - **Tests**: `pytest tests/integration/ -v`.
  - **Review Checklist**: Confidence vs certainty clearly separated in outputs.
  - **Acceptance Criteria**: Complete functional workflow verified.

- **PR-196**: `Verify Admin Dashboard governance, metrics, and audit trail`
  - **Issue / Task**: `ISSUE-196` / `TASK-196` | **Branch**: `qa/task-196-admin-qa` | **Status**: `Pending GitHub PR`
  - **Description**: Confirm admin user management, active ML model info, system stats, global detections, and monitoring endpoints pass QA.
  - **Target Changes**: Admin verification checks.
  - **Tests**: `pytest tests/integration/test_admin_workflow.py tests/api/test_api_admin_ml.py -v`.
  - **Review Checklist**: Strict non-admin 403 boundary verified.
  - **Acceptance Criteria**: Admin module ready for production use.

- **PR-197**: `Verify defensive security posture across all threat vectors`
  - **Issue / Task**: `ISSUE-197` / `TASK-197` | **Branch**: `qa/task-197-sec-qa` | **Status**: `Pending GitHub PR`
  - **Description**: Final verification of URL defanging, no attachment execution, Argon2id hashing, CSRF, XSS, SQLi, and CSV injection defenses.
  - **Target Changes**: Security test run.
  - **Tests**: `pytest tests/api/test_security_hardening.py -v`.
  - **Review Checklist**: Zero outbound network calls during email/URL inspection.
  - **Acceptance Criteria**: All security controls verified passing.

- **PR-198**: `Run final complete pytest -v suite with zero failures`
  - **Issue / Task**: `ISSUE-198` / `TASK-198` | **Branch**: `qa/task-198-final-pytest` | **Status**: `Pending GitHub PR`
  - **Description**: Execute full test suite after final edits and verify 100% pass rate.
  - **Target Changes**: None (verification run).
  - **Tests**: `pytest -v`.
  - **Review Checklist**: Inspect every test count, duration, and output line.
  - **Acceptance Criteria**: Complete `pytest -v` passes with exit code 0.

- **PR-199**: `Audit local Git commit history and roadmap traceability`
  - **Issue / Task**: `ISSUE-199` / `TASK-199` | **Branch**: `qa/task-199-git-audit` | **Status**: `Pending GitHub PR`
  - **Description**: Confirm every local commit is genuine, non-empty, well-messaged, and accurately cross-referenced against roadmaps.
  - **Target Changes**: Roadmap status updates where implemented locally.
  - **Tests**: `git log --stat --oneline`.
  - **Review Checklist**: Zero empty/backdated commits; remote PRs never falsely marked merged.
  - **Acceptance Criteria**: Honest, clean Git audit trail.

- **PR-200**: `Prepare v1.0.0 release checklist and GitHub remote push guide`
  - **Issue / Task**: `ISSUE-200` / `TASK-200` | **Branch**: `release/task-200-v1-release` | **Status**: `Pending GitHub PR`
  - **Description**: Finalize release readiness summary and provide exact manual `gh` / `git` commands for remote repository publishing and PR execution.
  - **Target Changes**: Final release notes & summary.
  - **Tests**: Full verification pass.
  - **Review Checklist**: All deliverables verified against Master Development Prompt.
  - **Acceptance Criteria**: Application ready for immediate local execution and GitHub collaboration.
