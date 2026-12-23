# Changelog

All notable changes to the **Intelligent Email Spam and Phishing Detection System** are documented in this file.

## [1.1.0] - 2026-12-23

### Added
- **Self-Service Account Profile & Password Rotation**: `/profile` page, `PATCH /api/v1/auth/me`, and `POST /api/v1/auth/change-password` with Argon2id verification, reuse prevention, session nonce rotation, and security audit trail.
- **GitHub Actions CI**: `.github/workflows/ci.yml` executing `pytest -v` and LOC/comment checks across Python 3.11 and 3.13.
- **Database Migrations**: Alembic migration setup (`alembic.ini`, `alembic/env.py`, `0001_initial_schema`) supporting SQLite batch mode and PostgreSQL.
- **Batch `.eml` Scanning**: `POST /api/v1/analysis/batch` endpoint and multi-file UI upload table supporting up to 10 `.eml` files with per-file fault isolation.
- **Markdown & SIEM Alert Exporters**: Standalone defanged Markdown forensic reports (`/export/markdown`) and SIEM CEF/ECS alert payloads (`/export/siem`).
- **Headless CLI Scanner**: `scripts/scan_eml.py` for offline terminal triage of `.eml` files and directories (`--json`, `--fail-on-high-risk`).

## [1.0.0] - 2026-12-23

### Added
- **Core Architecture**: FastAPI application factory, Pydantic Settings validation, rotating secret-redacting logger, domain exception handlers, and SQLAlchemy 2.0 ORM supporting SQLite (WAL + FK cascades) and PostgreSQL pooling.
- **Security Layer**: Argon2id password hashing with timing-safe dummy check, HMAC-signed HTTP-only session cookies, session-bound CSRF validation, sliding-window rate limiter, `.eml` upload guard (size, magic bytes, MIME depth), Bleach HTML sanitization, URL defanging (`hxxp`/`[.]`), and CSV formula-injection neutralization.
- **Detection Engines**: RFC 5322 email parser with in-memory attachment SHA-256/entropy inspection, NLTK + obfuscation normalizer, static URL & homograph/typosquatting analyzer, social-engineering & BEC phishing engine, and weighted risk scorer separating ML confidence from security certainty.
- **Machine Learning Pipeline**: Leakage-free deduplicated dataset loader, TF-IDF + MinMax-scaled lexical `FeatureUnion`, multi-algorithm trainer (`Naive Bayes`, `Logistic Regression`, `Random Forest`) trained on Apache SpamAssassin + Open Phishing Email (CC BY-SA 4.0) + UCI SMS Spam (CC BY 4.0), SHA-256 verified model registry, and sparse token attribution.
- **Frontend & APIs**: Versioned `/api/v1/*` REST endpoints and 12 responsive Bootstrap 5 + Chart.js web pages with persistent Dark and Light cybersecurity themes.
- **Tests & Documentation**: Comprehensive unit, integration, API, and security hardening Pytest suites, Docker deployment files, technical docs, and 200-task Commit & Pull Request roadmaps.
