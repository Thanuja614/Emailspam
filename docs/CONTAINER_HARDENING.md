# Container Hardening & CI Security Verification Guide

## 1. Non-Root Container Security & Schema Migrations (`Dockerfile`)

- Runs `uvicorn` under dedicated unprivileged `appuser` / `appgroup` system accounts (`USER appuser`).
- Includes `alembic.ini` and `alembic/` inside the container image so database schema upgrades run cleanly prior to worker startup:

```bash
alembic upgrade head
```

- Exposes container health checks on `/api/v1/health` cleanly without shipping development `.env` credentials or `.db` state files.

## 2. Automated CI Security Audit Workflow (`.github/workflows/security-audit.yml`)

Every push or Pull Request to `main` validates:
1. `python scripts/security_audit.py --json` (verifies `model_manifest.json` SHA-256 digests, upload bounds, and rate limits).
2. `python scripts/benchmark_pipeline.py --iterations 2 --json` (regression smoke check on static throughput).
3. `python scripts/export_sample_rules.py --output-dir ./ci_rules_out --json` (ensures Sigma, YARA, and SARIF 2.1.0 synthesis succeeds cleanly).
