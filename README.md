# Intelligent Email Spam and Phishing Detection System (SentinelMail)

A production-grade cybersecurity SaaS web application built with **FastAPI**, **SQLAlchemy 2.0**, **Scikit-learn**, **NLTK**, **Bootstrap 5**, and **Chart.js** to analyze emails statically for spam, phishing indicators, brand impersonation, deceptive URLs, social engineering, and risky attachment metadata.

---

## Core Capabilities

- **User Authentication & RBAC**: Argon2id password hashing, password strength policy, timed HMAC-signed `HttpOnly` session cookies, session-bound CSRF validation, brute-force account lockout, and role-based access (`user` / `admin`).
- **RFC 5322 & `.eml` Static Parser**: Extracts `From`, `Reply-To`, `Return-Path`, `Subject`, `Received` hops, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), plus in-memory attachment SHA-256, Shannon entropy, and double-extension inspection (never executes or writes attachments to disk).
- **Leakage-Free ML Spam Engine**: Trains and compares **Multinomial Naive Bayes**, **Logistic Regression**, and **Random Forest** using TF-IDF (unigrams/bigrams) fused with MinMax-scaled lexical signals on deduplicated open-licensed corpora (`Apache SpamAssassin`, `UCI SMS Spam CC BY 4.0`, and `Open Phishing Email CC BY-SA 4.0`).
- **Phishing & Static URL Engine**: Detects urgency coercion, credential/MFA harvesting, BEC payment fraud, display-name brand spoofing, `Reply-To` mismatches, hidden HTML traps, punycode (`xn--`), IP-literal URLs, `@` userinfo obfuscation, URL shorteners, and Levenshtein brand typosquatting—displaying all links strictly defanged (`hxxp://`, `[.]`) with zero outbound network requests.
- **Explainable Risk Scoring**: Combines ML spam probability, phishing cues, URL risk, sender anomalies, and attachment risk into `Safe / Low Risk`, `Suspicious / Medium Risk`, or `High Risk / Potential Phishing`, explicitly separating **ML Statistical Confidence** from **Security Certainty**.
- **Interactive Dashboard, Reports & Admin Console**: 12 responsive web pages with persistent **Dark and Light cybersecurity themes**, Chart.js visualizations, filtered analysis history, formula-safe CSV/JSON exports, and an Admin Operations Console.

---

## Verified ML Holdout Metrics

Trained on `21,720` deduplicated messages and evaluated strictly on `5,431` unseen holdout samples:

| Algorithm | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
|---|---|---|---|---|---|
| **Logistic Regression (Balanced L2)** *(Active)* | **97.40%** | **95.69%** | **96.49%** | **96.09%** | **0.9955** |
| **Random Forest (120 Trees)** | 95.93% | 97.07% | 90.41% | 93.62% | 0.9924 |
| **Multinomial Naive Bayes** | 95.65% | 95.40% | 91.25% | 93.28% | 0.9898 |

---

## Quickstart Setup

### 1. Environment & Dependencies (Python 3.11+)
```bash
git clone <your-repo-url>
cd email-spam-phishing-detector

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

### 2. Download Open-Licensed Datasets & Train Models
```bash
python scripts/download_datasets.py
python scripts/train_models.py
```

### 3. Optional Local Seed & Launch
```bash
python scripts/seed_data.py
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` for the Web UI or `http://127.0.0.1:8000/docs` for interactive OpenAPI documentation.

---

## Running Tests & Metrics Verification

```bash
pytest -v
python scripts/scan_eml.py data/samples --json
python scripts/project_metrics.py
```

---

## Repository Structure

```text
email-spam-phishing-detector/
├── .github/workflows/ci.yml # GitHub Actions CI matrix (Python 3.11 & 3.13)
├── alembic/            # SQLAlchemy Alembic schema migrations (SQLite & PostgreSQL)
├── app/
│   ├── api/            # Versioned /api/v1 REST routers & dependencies
│   ├── ml/             # Dataset loader, TF-IDF FeatureUnion, trainer, registry, predictor
│   ├── models/         # SQLAlchemy 2.0 ORM models (SQLite + PostgreSQL compatible)
│   ├── schemas/        # Pydantic v2 validation schemas
│   ├── security/       # Argon2id, signed sessions, CSRF, sanitizer, upload guard, rate limiter
│   ├── services/       # Email parser, preprocessor, URL/phishing/risk engines, reports, admin
│   ├── static/         # Dark/Light theme CSS + Chart.js & fetch client JS
│   ├── templates/      # 12 Jinja2 Bootstrap 5 cybersecurity pages + partials
│   ├── web/            # Server-rendered page routes
│   ├── config.py       # Validated environment settings
│   ├── database.py     # SQLite WAL/FK & PostgreSQL engine factory
│   ├── exceptions.py   # Domain exceptions & HTTP error handlers
│   ├── logging_config.py # Rotating structured logger with secret redaction
│   └── main.py         # FastAPI app factory & security headers middleware
├── data/
│   ├── raw/            # Open-licensed corpora (gitignored raw blobs + README)
│   └── samples/        # Sanitized RFC 5322 .eml fixtures for testing
├── docs/
│   ├── roadmap/        # 200-task COMMIT_ROADMAP.md & PR_ROADMAP.md
│   └── *.md            # Architecture, DB Schema, API, ML, Security, Testing, Deployment, GitHub docs
├── models/             # Serialized .joblib pipelines & SHA-256 model_manifest.json
├── scripts/            # Dataset download, ML training, seeding, and LOC metrics CLIs
├── tests/              # Unit, integration, API, and security hardening Pytest suites
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

---

## Documentation Index

- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [API Documentation](docs/API_DOCUMENTATION.md)
- [ML Pipeline & Benchmarks](docs/ML_PIPELINE.md)
- [Dataset Guide & Licensing](docs/DATASET_GUIDE.md)
- [Security Design & Threat Model](docs/SECURITY_DESIGN.md)
- [Testing Guide](docs/TESTING_GUIDE.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [GitHub Workflow & Manual Setup](docs/GITHUB_WORKFLOW.md)
- [200-Task Commit Roadmap](docs/roadmap/COMMIT_ROADMAP.md)
- [200-Task Pull Request Roadmap](docs/roadmap/PR_ROADMAP.md)

## License
Distributed under the [MIT License](LICENSE).
