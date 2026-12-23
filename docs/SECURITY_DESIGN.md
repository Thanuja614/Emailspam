# Security Design & Threat Model (`docs/SECURITY_DESIGN.md`)

## 1. Threat Assumptions

Every user-submitted email body, pasted header block, `.eml` upload, attachment filename, and extracted URL is treated as **hostile untrusted input**.

## 2. Implemented Controls Matrix

| Threat Vector | Mitigation Implemented | Code Location | Verified By |
|---|---|---|---|
| **Malicious Attachments / Execution** | Attachments are never written to disk or executed; only in-memory SHA-256, Shannon entropy, double-extension, and MIME metadata are recorded. | `app/services/email_parser.py` | `tests/unit/test_email_parser.py` |
| **Disguised Binary / Oversized Uploads** | `.eml` extension check, 5 MB limit (`413`), magic-byte blocking (`MZ`, ELF, PDF, ZIP, RAR, GZIP), null-byte rejection, and 64-part MIME depth cap. | `app/security/upload_guard.py` | `tests/unit/test_security.py`, `tests/api/test_security_hardening.py` |
| **Unsafe Phishing URLs** | Zero outbound DNS/HTTP requests; `tldextract` runs in offline snapshot mode; links stored/displayed strictly defanged (`hxxp://`, `[.]`). | `app/services/url_analyzer.py`, `app/security/sanitizer.py` | `tests/unit/test_url_analyzer.py` |
| **Stored Cross-Site Scripting (XSS)** | Jinja2 autoescaping enabled (`|safe` forbidden on email inputs), Bleach HTML stripping on excerpts, JS DOM rendering uses `textContent`. | `app/security/sanitizer.py`, `app/static/js/*.js` | `tests/api/test_security_hardening.py` |
| **CSV Formula Injection** | `sanitize_csv_cell()` neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r` (including after leading whitespace) by prefixing `'`. | `app/security/sanitizer.py`, `app/services/report_service.py` | `tests/api/test_api_dashboard_reports.py` |
| **SQL Injection** | Parameterized SQLAlchemy 2.0 ORM expressions everywhere; LIKE wildcards (`%`, `_`) escaped literally in search filters. | `app/services/report_service.py`, `app/security/sanitizer.py` | `tests/api/test_security_hardening.py` |
| **Weak Passwords & Enumeration** | Argon2id password hashing, password strength validator, 5-attempt temporary lockout, and dummy Argon2 check on unknown users. | `app/security/password.py`, `app/services/auth_service.py` | `tests/integration/test_auth_flow.py` |
| **Session Hijacking & CSRF** | HMAC-signed `HttpOnly` timed cookies + session-nonce-bound HMAC CSRF tokens verified via `hmac.compare_digest`. | `app/security/session.py`, `app/api/deps.py` | `tests/unit/test_security.py`, `tests/api/test_security_hardening.py` |
| **Brute Force & Analysis Floods** | Thread-safe sliding-window rate limiter with stale bucket pruning (`429 Retry-After`). | `app/security/rate_limiter.py` | `tests/api/test_security_hardening.py` |
| **Tampered ML Artifacts** | `model_manifest.json` SHA-256 checksum verification prior to `joblib.load()`. | `app/ml/registry.py` | `tests/unit/test_ml_pipeline.py` |
| **Clickjacking / MIME Sniffing** | Global security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`). | `app/main.py` | `tests/api/test_security_hardening.py` |
| **Secret Exposure in Logs** | `SecretRedactingFilter` masks passwords, bearer tokens, session cookies, and CSRF secrets before log output. | `app/logging_config.py` | `app/logging_config.py` |

## 3. Production Operational Hardening
- Configure `APP_ENV=production`, `COOKIE_SECURE=true`, and cryptographically random 64-char `SECRET_KEY` / `CSRF_SECRET_KEY` behind HTTPS TLS termination.
