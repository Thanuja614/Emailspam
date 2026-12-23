# Testing Guide (`docs/TESTING_GUIDE.md`)

SentinelMail uses **Pytest** with strict markers (`unit`, `integration`, `api`) defined in `pyproject.toml`.

## Test Suite Architecture

- `tests/conftest.py`: Creates isolated temporary SQLite databases, overrides `Settings` per test, trains fast deterministic synthetic pipelines on temp directories (never mutating production `models/` or local DB), and provides TestClient and auth helpers.
- `tests/unit/`: Isolated component tests (`test_security.py`, `test_email_parser.py`, `test_text_preprocessor.py`, `test_url_analyzer.py`, `test_phishing_detector.py`, `test_risk_scorer.py`, `test_ml_pipeline.py`, `test_config_and_db.py`).
- `tests/integration/`: Cross-layer service and web rendering workflows (`test_auth_flow.py`, `test_analysis_workflow.py`, `test_web_pages.py`).
- `tests/api/`: End-to-end REST contract, RBAC, and security hardening tests (`test_api_auth.py`, `test_api_analysis.py`, `test_api_dashboard_reports.py`, `test_api_admin_ml.py`, `test_security_hardening.py`).

## Running Tests

Activate your virtual environment and run the full test suite:

```bash
pytest -v
```

Run specific marker subsets:

```bash
pytest -v -m unit
pytest -v -m integration
pytest -v -m api
```

Run with coverage:

```bash
pytest -v --cov=app --cov-report=term-missing
```
