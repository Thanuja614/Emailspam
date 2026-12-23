# Changelog

All notable changes to the **Intelligent Email Spam and Phishing Detection System** are documented in this file.

## [1.0.0] - 2026-12-23

### Added
- **Core Architecture**: FastAPI application factory, Pydantic Settings validation, rotating secret-redacting logger, domain exception handlers, and SQLAlchemy 2.0 ORM supporting SQLite (WAL + FK cascades) and PostgreSQL pooling.
- **Security Layer**: Argon2id password hashing with timing-safe dummy check, HMAC-signed HTTP-only session cookies, session-bound CSRF validation, sliding-window rate limiter, `.eml` upload guard (size, magic bytes, MIME depth), Bleach HTML sanitization, URL defanging (`hxxp`/`[.]`), and CSV formula-injection neutralization.
- **Detection Engines**: RFC 5322 email parser with in-memory attachment SHA-256/entropy inspection, NLTK + obfuscation normalizer, static URL & homograph/typosquatting analyzer, social-engineering & BEC phishing engine, and weighted risk scorer separating ML confidence from security certainty.
- **Machine Learning Pipeline**: Leakage-free deduplicated dataset loader, TF-IDF + MinMax-scaled lexical `FeatureUnion`, multi-algorithm trainer (`Naive Bayes`, `Logistic Regression`, `Random Forest`) trained on Apache SpamAssassin + Open Phishing Email (CC BY-SA 4.0) + UCI SMS Spam (CC BY 4.0), SHA-256 verified model registry, and sparse token attribution.
- **Frontend & APIs**: Versioned `/api/v1/*` REST endpoints and 12 responsive Bootstrap 5 + Chart.js web pages with persistent Dark and Light cybersecurity themes.
- **Tests & Documentation**: Comprehensive unit, integration, API, and security hardening Pytest suites, Docker deployment files, technical docs, and 200-task Commit & Pull Request roadmaps.
