# Threat Intelligence, Report Digests & Pipeline Benchmarking

## 1. Threat Intelligence IOC & STIX 2.1 Endpoints (`/api/v1/threat-intel`)

All endpoints require an authenticated session and enforce ownership isolation (`403 Forbidden` for other standard users).

- **`GET /api/v1/threat-intel/{analysis_uuid}/iocs`**
  - Extracts and deduplicates static observables from an analyzed email:
    - Defanged URLs (`hxxp://` / `[.]`) and canonical URL patterns
    - Sender and linked hostnames (`domain`)
    - Direct IPv4 literals (`ipv4`)
    - Attachment SHA-256 digests (`sha256`, metadata-only)
  - Infers **MITRE ATT&CK Enterprise** techniques from observed threat signals:
    - `T1566.001` — Phishing: Spearphishing Attachment
    - `T1566.002` — Phishing: Spearphishing Link
    - `T1656` — Impersonation (`bec_financial_fraud`, `header_auth_failure`, `brand_impersonation`, DMARC fail)
    - `T1598` — Phishing for Information (`credential_harvesting`)
    - `T1027` — Obfuscated Files or Information (`obfuscation`, punycode domains)

- **`GET /api/v1/threat-intel/{analysis_uuid}/stix`**
  - Downloads a deterministic STIX 2.1 JSON bundle (`application/stix+json`) with reproducible UUIDv5 identifiers (`identity`, `indicator`, and `attack-pattern` SDOs).

## 2. Threat Digest Endpoint (`/api/v1/reports/digest`)

- **`GET /api/v1/reports/digest?days=30`**
  - Returns user-scoped aggregations across a rolling window (`1..365` days): `total_analyzed`, `average_risk_score`, `risk_breakdown`, `ml_breakdown`, `top_sender_domains`, and `top_threat_categories`.

## 3. Pipeline Latency & Throughput Benchmarking CLI

Run offline end-to-end static pipeline benchmarks across `.eml` samples without mutating database tables:

```powershell
.\.venv\Scripts\python.exe scripts\benchmark_pipeline.py --iterations 5 --json
```

Outputs `min_ms`, `mean_ms`, `p50_ms`, `p95_ms`, `max_ms`, and `throughput_emails_per_sec` alongside active ML model status.
