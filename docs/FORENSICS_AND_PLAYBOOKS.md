# Deep Forensics, Response Playbooks, YARA Synthesis & Security Self-Audit

## 1. Deep Static Forensics (`app/forensics/` & `/api/v1/forensics`)

- **DKIM Tag Inspector (`dkim_inspector.py`)**: Parses folded RFC 6376 `DKIM-Signature` tags (`v`, `a`, `c`, `d`, `s`, `h`, `bh`, `b`), flags weak SHA-1 algorithms (`rsa-sha1`), un-signed `From` headers, and organizational `From` alignment mismatches without performing DNS queries.
- **DMARC / SPF Evaluators (`dmarc_spf_inspector.py`)**: Parses TXT policy strings (`v=DMARC1`, `v=spf1`), flagging `p=none`, partial `pct<100` enforcement, missing `rua=` reporting, permissive `+all` wildcards, and >10 `include:` DNS-lookup risks.
- **Unicode Confusable & IDN Homoglyph Detector (`homoglyph_detector.py`)**: Decodes `xn--` punycode via `idna`, folds mixed-script Cyrillic/Greek lookalikes and leetspeak into ASCII skeletons, and surfaces spoofing targets.
- **HTML Smuggling & Unicode Bidi RLO Detector (`smuggling_detector.py`)**: Detects client-side JS Blob/atob droppers, data URI binary embeds, `<meta refresh>`, and `U+202E` right-to-left override filename masking.
- **REST Endpoint**: `GET /api/v1/forensics/{analysis_uuid}/deep-scan` (authenticated, owner-isolated).

## 2. Incident Response Playbooks & YARA Synthesis (`app/playbooks/`)

- **`GET /api/v1/threat-intel/{analysis_uuid}/playbook`**: Synthesizes prioritized (`P1`/`P2`/`P3`) Containment, Eradication, Investigation, and Hardening steps tailored to attachments, credential traps, BEC lures, and auth failures.
- **`GET /api/v1/threat-intel/{analysis_uuid}/yara`**: Synthesizes an escaped offline YARA hunting rule targeting observed malicious indicators (`attachment/domain/URL/subject`).

## 3. Static Deployment Security Self-Audit CLI

Run offline deployment posture and ML model manifest SHA-256 verification before deployment or inside CI/CD pipelines:

```powershell
.\.venv\Scripts\python.exe scripts\security_audit.py --json
```
