# SOC Integrations, Detection Exporters & Operational CLI Guide

## 1. Threat Intelligence & Detection Rule Endpoints (`/api/v1/threat-intel`)

All endpoints require authentication and enforce per-owner authorization (`403 Forbidden` for other standard accounts):

| Endpoint | Output Format | Description |
| :--- | :--- | :--- |
| `GET /api/v1/threat-intel/{uuid}/iocs` | JSON (`application/json`) | Deduplicated defanged URLs, domains, IPv4 addresses, attachment SHA-256 hashes, and MITRE ATT&CK techniques |
| `GET /api/v1/threat-intel/{uuid}/stix` | STIX 2.1 (`application/stix+json`) | Deterministic UUIDv5 STIX 2.1 bundle (`identity`, `indicator`, `attack-pattern`) |
| `GET /api/v1/threat-intel/{uuid}/playbook` | JSON (`application/json`) | Prioritized `P1`/`P2`/`P3` containment, eradication, and hardening steps |
| `GET /api/v1/threat-intel/{uuid}/yara` | YARA (`text/plain`) | Offline YARA v4 mail-gateway hunting rule with escaped literals |
| `GET /api/v1/threat-intel/{uuid}/sigma` | Sigma (`application/x-yaml`) | Sigma YAML rule targeting email subject, domains, and SHA-256 digests |
| `GET /api/v1/threat-intel/{uuid}/sarif` | SARIF 2.1.0 (`application/sarif+json`) | OASIS SARIF findings schema for DevSecOps pipelines |
| `GET /api/v1/threat-intel/{uuid}/chatops` | Block-Kit JSON | Strictly defanged Slack/Teams notification card (zero outbound webhooks) |

## 2. Attachment Triage, Deep Forensics & ML Diagnostics

- `POST /api/v1/analyzers/inspect-attachment` (CSRF required): Static non-executing magic-byte, ZIP bomb/manifest, PDF JS/OpenAction, and Office VBA/RTF triage.
- `GET /api/v1/forensics/{uuid}/deep-scan`: Mixed-script homoglyph, IDN punycode, Unicode RLO, and smuggling diagnostics.
- `GET /api/v1/ml/diagnostics` & `POST /api/v1/ml/threshold-sweep`: Real PSI score drift detection and probability threshold calibration.
- `GET /api/v1/reports/digest?days=30`: User-scoped domain, risk, and threat category rollup.

## 3. Offline CLI Utilities (`scripts/`)

```powershell
.\.venv\Scripts\python.exe scripts\scan_eml.py data\samples --json
.\.venv\Scripts\python.exe scripts\benchmark_pipeline.py --iterations 5 --json
.\.venv\Scripts\python.exe scripts\security_audit.py --json
.\.venv\Scripts\python.exe scripts\export_sample_rules.py --output-dir .\tmp_rules --json
.\.venv\Scripts\python.exe scripts\check_dataset_quality.py --path .\data\corpus.csv --json
```
