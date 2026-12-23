# System Architecture — Intelligent Email Spam and Phishing Detection System

## 1. Architectural Overview

The **Intelligent Email Spam and Phishing Detection System (SentinelMail)** is structured as a modular, layered SaaS web application built with **FastAPI**, **SQLAlchemy 2.0**, **Scikit-learn**, **NLTK**, **Jinja2**, **Bootstrap 5**, and **Chart.js**.

The core design principle is **defense-in-depth over untrusted email artifacts**. Every raw email body, header, URL, and `.eml` attachment is treated as hostile input and analyzed strictly statically—no attachments are ever executed, no external URLs are fetched or opened automatically, and HTML content is neutralized before persistence or rendering.

```mermaid
flowchart TD
    UI["Web UI (12 Jinja2 Pages + Bootstrap 5 + Chart.js)"] -->|"HTTPS / CSRF + Signed Session Cookie"| API["FastAPI Web & REST API Layer"]
    CLI["Admin & ML CLI Scripts"] --> ML["ML Training & Registry Pipeline"]
    API --> SEC["Security Guardrails (Argon2id, Rate Limiter, Upload Guard, Sanitizer)"]
    API --> ORCH["Analysis Orchestrator Service"]
    ORCH --> PARSER["Email Parser (.eml / RFC 5322 + Header Auth + Attachment Metadata)"]
    ORCH --> PRE["NLTK Text Preprocessor & Obfuscation Normalizer"]
    ORCH --> URL["Static URL & Homograph Analyzer"]
    ORCH --> PHISH["Phishing & Social Engineering Engine"]
    PRE --> MLINF["Spam ML Inference Engine (TF-IDF + NB / LogReg / RF)"]
    PARSER --> ORCH
    MLINF --> RISK["Risk Scoring Engine (Confidence vs Security Certainty)"]
    URL --> RISK
    PHISH --> RISK
    RISK --> DB[("SQLAlchemy 2.0 (SQLite Dev / PostgreSQL Prod)")]
    API --> DB
```

## 2. Layered Module Breakdown

### 2.1 Configuration, Logging & Database (`app/config.py`, `app/database.py`, `app/logging_config.py`)
- **Environment-driven Settings**: Powered by `pydantic-settings`, validating secrets, database URLs, upload limits, and rate-limiting parameters at startup.
- **Database Portability**: SQLAlchemy 2.0 ORM supporting `sqlite:///...` locally (with WAL/foreign-key pragmas) and `postgresql+psycopg://...` in production with pooled connections.
- **Structured Logging**: Rotating JSON/line logs with sensitive-field redaction (never logging raw passwords, session tokens, or full email bodies).

### 2.2 Security Layer (`app/security/`)
- **Password Security (`password.py`)**: Argon2id hashing via `argon2-cffi` with automatic rehash detection and complexity enforcement.
- **Session & CSRF (`session.py`)**: HMAC-signed HTTP-only cookies via `itsdangerous.URLSafeTimedSerializer` plus per-session CSRF tokens checked on mutating web and API actions.
- **Upload & Size Guardrails (`upload_guard.py`)**: Strict `.eml` extension/content validation, 5 MB file limit, maximum 64 MIME parts (anti-zip/MIME-bomb), and zero execution/disk-drop of attachment payloads.
- **Sanitization (`sanitizer.py`)**: Bleach HTML sanitization, safe path normalization, and CSV formula-injection neutralization (`=`, `+`, `-`, `@` prefix escaping).
- **Rate Limiting (`rate_limiter.py`)**: Sliding-window per-client throttling on authentication and analysis endpoints.

### 2.3 Email Parsing & Inspection (`app/services/email_parser.py`)
- Parses raw pasted text or RFC 5322 `.eml` byte streams using Python's `email.policy.default`.
- Extracts `From` display name & address, `Reply-To`, `Return-Path`, `Subject`, `Message-ID`, `Date`, `Received` hops, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC` header outcomes).
- Extracts plain-text and HTML MIME bodies safely.
- Enumerates attachment metadata only (filename, declared MIME type, byte size, SHA-256 hash, Shannon entropy, double-extension/executable risk classification) without writing attachments to disk or executing them.

### 2.4 NLP Preprocessing & ML Spam Engine (`app/services/text_preprocessor.py`, `app/ml/`)
- **Leakage-free Scikit-learn Pipeline**: Splits stratified training and holdout test data before fitting TF-IDF vectorizers or scalers.
- **Text Preprocessing**: HTML stripping, zero-width/obfuscation cleanup, tokenization, stop-word filtering, and WordNet/Porter normalization with graceful offline fallback if corpora are minimal.
- **Multi-Algorithm Comparison**: Trains and evaluates **Multinomial Naive Bayes**, **Logistic Regression**, and **Random Forest** on real open-licensed corpora, computing Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and ROC-AUC.
- **Model Registry & Explainability**: Serializes versioned `.joblib` pipelines alongside SHA-256 integrity hashes and `model_manifest.json`, and extracts top contributing TF-IDF tokens for every prediction.

### 2.5 Static URL & Phishing Detection (`app/services/url_analyzer.py`, `app/services/phishing_detector.py`)
- **URL Analyzer**: Extracts links from plaintext and HTML `<a href>` anchor mismatches (`display_text != href`), detects IP-literal URLs, URL shorteners, `@` userinfo traps, punycode (`xn--`) IDN homographs, Levenshtein distance brand spoofing, suspicious TLDs, excessive subdomains, and credential-harvesting paths.
- **Phishing Detector**: Detects social-engineering categories (urgency/account suspension, fear/legal threat, financial wire/BEC impersonation, credential/OTP/MFA harvesting, prize/refund lure), sender domain vs `Reply-To`/`Return-Path` inconsistencies, display-name brand impersonation, hidden HTML text, and external `<form>` actions.

### 2.6 Risk Scoring Engine (`app/services/risk_scorer.py`)
- Combines normalized weighted signals across five dimensions:
  1. ML Spam Probability (`0..100`)
  2. Phishing & Social Engineering Indicators (`0..100`)
  3. URL Threat Signals (`0..100`)
  4. Sender & Header Authentication Anomalies (`0..100`)
  5. Attachment Metadata Risk (`0..100`)
- Maps composite score (`0..100`) into three actionable tiers:
  - **0–29**: `Safe / Low Risk`
  - **30–64**: `Suspicious / Medium Risk`
  - **65–100**: `High Risk / Potential Phishing`
- **Confidence vs Security Certainty Separation**: Explicitly distinguishes statistical ML model confidence (e.g., how confident the TF-IDF classifier is relative to its training distribution) from overall security certainty (e.g., a clean-looking ML score overridden by a `DMARC=fail` + mismatched credential-harvesting URL, or limited header context on pasted snippets).

### 2.7 Presentation & API Layer (`app/api/`, `app/web/`, `app/templates/`, `app/static/`)
- **REST API (`/api/v1/*`)**: Versioned JSON endpoints with OpenAPI docs at `/docs`.
- **Web Application (12 Pages)**: Landing, Login, Register, Main Dashboard, Email Analysis, Spam Detection Results, Phishing Analysis, Analysis History, Reports, Admin Dashboard, About, and Contact—supporting persistent Dark and Light cybersecurity themes.
