# 200-Task Commit Roadmap

This roadmap breaks the **Intelligent Email Spam and Phishing Detection System** into **200 genuine, independently verifiable commit tasks** organized across the **20 development stages** (10 tasks per stage).

> **Integrity Policy**: No empty commits, artificial history, duplicated changes, or backdated timestamps are permitted. Each task maps to a real deliverable and verification check.

---

## Stage 1: Project Initialization (`TASK-001` – `TASK-010`)
- `TASK-001` | `chore(repo): initialize git repository, directory tree, and MIT LICENSE` | Verify repo tree & license file.
- `TASK-002` | `chore(config): add .gitignore, .env.example, and pyproject.toml pytest markers` | Verify ignored artifacts & pytest discovery.
- `TASK-003` | `chore(deps): pin Python 3.11+ requirements in requirements.txt` | Verify clean venv dependency resolution.
- `TASK-004` | `docs(arch): author system architecture specification and trust boundaries` | Verify Mermaid diagrams & component boundaries.
- `TASK-005` | `docs(db): design normalized ERD and SQLite/PostgreSQL schema specification` | Verify all 8 entities and FK relations.
- `TASK-006` | `docs(github): add CONTRIBUTING.md, issue templates, and PR template` | Verify GitHub community template files.
- `TASK-007` | `docs(roadmap): create 200-task commit roadmap across 20 stages` | Verify 200 unique commit tasks documented.
- `TASK-008` | `docs(roadmap): create 200-task pull request roadmap with acceptance criteria` | Verify 200 unique PR tasks documented.
- `TASK-009` | `docs(changelog): initialize CHANGELOG.md and dataset raw-data README` | Verify dataset licensing & changelog structure.
- `TASK-010` | `chore(samples): add sanitized benign, spam, and phishing .eml test fixtures` | Verify safe RFC 5322 sample fixtures.

## Stage 2: Backend Architecture (`TASK-011` – `TASK-020`)
- `TASK-011` | `feat(config): implement pydantic-settings configuration with env validation` | Test dev/prod settings & secret checks.
- `TASK-012` | `feat(logging): configure rotating structured logger with credential redaction` | Verify log formatting & redaction filter.
- `TASK-013` | `feat(errors): add domain exception hierarchy and JSON/HTML error handlers` | Verify 400/401/403/404/413/429/500 handlers.
- `TASK-014` | `feat(core): build FastAPI application factory with lifespan initialization` | Verify startup DB & ML model boot sequence.
- `TASK-015` | `feat(middleware): add security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy)` | Verify response headers on all routes.
- `TASK-016` | `feat(health): implement /api/v1/health liveness and readiness endpoints` | Test DB & ML readiness payload.
- `TASK-017` | `feat(di): create FastAPI dependency providers for DB session and client IP extraction` | Verify session cleanup on request exit.
- `TASK-018` | `feat(static): configure Jinja2 template engine, custom filters, and static mount` | Verify template rendering & URL generation.
- `TASK-019` | `feat(rate-limit): implement sliding-window in-memory rate limiter for sensitive routes` | Unit-test burst blocking & reset windows.
- `TASK-020` | `feat(api): scaffold versioned /api/v1 router registry and OpenAPI metadata` | Verify OpenAPI schema generation at `/docs`.

## Stage 3: Database Development (`TASK-021` – `TASK-030`)
- `TASK-021` | `feat(db): implement SQLAlchemy 2.0 engine with SQLite WAL/FK pragmas & PostgreSQL pooling` | Verify SQLite FK enforcement & engine creation.
- `TASK-022` | `feat(models): define User ORM model with roles, lockout counters, and timestamps` | Test user persistence & unique constraints.
- `TASK-023` | `feat(models): define EmailAnalysis ORM model with ML, phishing, and risk fields` | Test analysis record lifecycle & indexes.
- `TASK-024` | `feat(models): define UrlIndicator ORM model with cascade deletion` | Test one-to-many URL indicator linking.
- `TASK-025` | `feat(models): define AttachmentIndicator ORM model for metadata-only records` | Test attachment hash & entropy persistence.
- `TASK-026` | `feat(models): define ThreatSignal ORM model for explainable indicator breakdown` | Test signal filtering by severity & category.
- `TASK-027` | `feat(models): define ModelRegistryRecord ORM model for trained ML metrics & checksums` | Test active model lookup & comparison queries.
- `TASK-028` | `feat(models): define AuditLog and ContactInquiry ORM models` | Test audit trail and contact triage persistence.
- `TASK-029` | `feat(db): add declarative table initialization and safe idempotent seed helper` | Verify clean table creation in empty DB.
- `TASK-030` | `test(db): verify foreign key cascades, constraint integrity, and query indexes` | Run database unit tests via pytest.

## Stage 4: Authentication (`TASK-031` – `TASK-040`)
- `TASK-031` | `feat(security): implement Argon2id password hashing and strength policy validator` | Test hash verification & weak-password rejection.
- `TASK-032` | `feat(security): implement signed HTTP-only session cookie serializer` | Test valid, expired, and tampered tokens.
- `TASK-033` | `feat(security): implement CSRF token generation and constant-time validation` | Test missing/invalid CSRF rejection.
- `TASK-034` | `feat(schemas): define Pydantic registration, login, and profile schemas` | Verify email format & username validation.
- `TASK-035` | `feat(auth): implement AuthService registration, duplicate checks, and lockout defense` | Test brute-force lockout after N failures.
- `TASK-036` | `feat(deps): implement current_user and require_admin FastAPI auth dependencies` | Test 401/403 responses for unauthorized access.
- `TASK-037` | `feat(api): expose POST /api/v1/auth/register, /login, /logout, and GET /me` | Run API authentication integration tests.
- `TASK-038` | `feat(web): wire /login, /register, and /logout web form handlers with flash feedback` | Verify browser-style cookie flow & redirects.
- `TASK-039` | `feat(audit): record login successes, failures, lockouts, and logouts to AuditLog` | Verify audit trail entries on auth events.
- `TASK-040` | `test(auth): build comprehensive authentication and session security test suite` | Verify all auth unit/API tests pass.

## Stage 5: Email Parsing (`TASK-041` – `TASK-050`)
- `TASK-041` | `feat(upload): implement upload_guard for .eml validation, 5MB limit, and MIME depth cap` | Test oversized/malformed/non-.eml rejection.
- `TASK-042` | `feat(parser): implement RFC 5322 header parser for From, Reply-To, Return-Path, Subject` | Test encoded-word UTF-8 headers & display names.
- `TASK-043` | `feat(parser): implement Authentication-Results parser for SPF, DKIM, and DMARC status` | Test pass/fail/softfail/missing header parsing.
- `TASK-044` | `feat(parser): implement Received header hop counter and relay anomaly extractor` | Test multi-hop Received chains.
- `TASK-045` | `feat(parser): implement safe recursive MIME tree walker with plain/HTML extraction` | Test multipart/alternative & nested multipart.
- `TASK-046` | `feat(parser): implement metadata-only attachment inspector (SHA-256, entropy, extensions)` | Verify double-extension & executable flags without disk write.
- `TASK-047` | `feat(parser): implement raw pasted-email parser handling headerless and full-header text` | Test both raw snippet and full header paste modes.
- `TASK-048` | `feat(parser): normalize parsed payload into immutable ParsedEmail dataclass` | Verify consistent schema across paste & `.eml` upload.
- `TASK-049` | `feat(sanitizer): sanitize HTML body previews via Bleach before storage or UI display` | Test XSS payload stripping in email HTML.
- `TASK-050` | `test(parser): add unit tests covering malformed encodings, attachments, and MIME bombs` | Run email parser unit suite via pytest.

## Stage 6: Text Preprocessing (`TASK-051` – `TASK-060`)
- `TASK-051` | `feat(nlp): implement HTML-to-text extractor preserving visible anchor context` | Test script/style removal and text recovery.
- `TASK-052` | `feat(nlp): implement Unicode zero-width and homoglyph obfuscation normalizer` | Test deceptive invisible char stripping.
- `TASK-053` | `feat(nlp): implement NLTK tokenizer with resilient regex fallback when offline` | Verify tokenization in both NLTK and fallback modes.
- `TASK-054` | `feat(nlp): implement stop-word filtering preserving high-signal security terms` | Verify negation/urgency tokens handled properly.
- `TASK-055` | `feat(nlp): implement Porter/WordNet normalization and URL/email placeholder masking` | Test token normalization consistency.
- `TASK-056` | `feat(nlp): compute lexical signal features (caps ratio, exclamation density, digit ratio)` | Test numeric feature extraction bounds.
- `TASK-057` | `feat(nlp): implement suspicious keyword and phrase scanner with context excerpts` | Verify categorized keyword detection.
- `TASK-058` | `feat(nlp): bundle preprocessing into scikit-learn compatible TextPreprocessor class` | Test idempotent transforms on edge strings.
- `TASK-059` | `feat(nlp): add batch preprocessing benchmark helper for ML dataset throughput` | Verify clean performance on corpus batches.
- `TASK-060` | `test(nlp): verify preprocessing determinism, obfuscation cleanup, and empty-input safety` | Run preprocessor unit tests via pytest.

## Stage 7: Spam Detection (`TASK-061` – `TASK-070`)
- `TASK-061` | `feat(data): build scripts/download_datasets.py for SpamAssassin, UCI SMS, and open phishing data` | Verify dataset checksums & license manifest.
- `TASK-062` | `feat(ml): implement dataset_loader with cleaning, null removal, and deduplication` | Test deduplication & schema validation.
- `TASK-063` | `feat(ml): enforce leakage-free stratified train/test splitting before vectorization` | Verify zero train/test overlap by content hash.
- `TASK-064` | `feat(ml): implement TF-IDF + lexical ColumnTransformer feature engineering pipeline` | Test pipeline fit/transform dimensionality.
- `TASK-065` | `feat(ml): implement trainer for MultinomialNB, LogisticRegression, and RandomForest` | Train models on real corpora without hardcoded scores.
- `TASK-066` | `feat(ml): compute Accuracy, Precision, Recall, F1, Confusion Matrix, and ROC-AUC` | Verify real metric calculations on holdout split.
- `TASK-067` | `feat(ml): serialize pipelines with SHA-256 checksums and model_manifest.json` | Verify artifact serialization & reload integrity.
- `TASK-068` | `feat(ml): implement thread-safe Predictor with top-contributing TF-IDF token attribution` | Test prediction probabilities & explanations.
- `TASK-069` | `feat(cli): build scripts/train_models.py to train, compare, and register models in DB` | Run end-to-end training CLI and inspect metrics.
- `TASK-070` | `test(ml): add leakage prevention, serialization integrity, and prediction unit tests` | Run ML pipeline pytest suite.

## Stage 8: Phishing Detection (`TASK-071` – `TASK-080`)
- `TASK-071` | `feat(phishing): define structured ThreatSignal and PhishingAssessment models` | Verify signal scoring schema.
- `TASK-072` | `feat(phishing): implement urgency, fear, and account-suspension cue detector` | Test detection across urgency templates.
- `TASK-073` | `feat(phishing): implement credential, MFA/OTP, and payment/wire-request detector` | Test BEC and credential-trap phrases.
- `TASK-074` | `feat(phishing): implement sender display-name brand impersonation detector` | Test e.g. PayPal display name from rogue domain.
- `TASK-075` | `feat(phishing): implement From vs Reply-To vs Return-Path domain mismatch analyzer` | Test mismatch flags & severity weights.
- `TASK-076` | `feat(phishing): implement SPF/DKIM/DMARC header failure & missing-auth analyzer` | Test penalty logic when headers fail vs absent.
- `TASK-077` | `feat(phishing): detect deceptive HTML patterns (hidden text, external form actions, pixels)` | Test hidden CSS span & `<form action>` rules.
- `TASK-078` | `feat(phishing): compute normalized phishing score (0-100) with explainable reasons` | Test benign vs multi-indicator phishing scores.
- `TASK-079` | `feat(phishing): aggregate social-engineering taxonomy counts for analytics views` | Verify category breakdowns.
- `TASK-080` | `test(phishing): write unit tests for BEC, brand spoofing, and benign false-positive guards` | Run phishing engine unit tests.

## Stage 9: URL Analysis (`TASK-081` – `TASK-090`)
- `TASK-081` | `feat(url): implement regex + BeautifulSoup URL extractor from plain and HTML bodies` | Test extraction from anchors, plain URLs, and brackets.
- `TASK-082` | `feat(url): implement HTML anchor display-text vs href mismatch detector` | Test deceptive `<a href="evil">paypal.com</a>`.
- `TASK-083` | `feat(url): implement IPv4/IPv6-literal, non-standard port, and @ userinfo trap checks` | Test `http://192.0.2.1/login` & `@` obfuscation.
- `TASK-084` | `feat(url): implement punycode (xn--) and mixed-script IDN homograph detector` | Test `xn--pple-43d.com` homograph detection.
- `TASK-085` | `feat(url): implement URL shortener registry and redirect-risk flagging` | Test bit.ly/tinyurl/t.co static flagging.
- `TASK-086` | `feat(url): implement Levenshtein edit-distance brand-typosquatting detector` | Test `paypa1.com`, `micros0ft-login.com`.
- `TASK-087` | `feat(url): analyze suspicious TLDs, excessive subdomains, path entropy, and login keywords` | Test high-entropy & `/verify-account` URLs.
- `TASK-088` | `feat(url): enforce defanged safe URL display (hxxp) and never fetch external URLs` | Verify zero outbound network calls during analysis.
- `TASK-089` | `feat(url): compute per-URL and aggregate email URL risk score` | Test multi-URL aggregation logic.
- `TASK-090` | `test(url): write comprehensive static URL analyzer unit tests` | Run URL analyzer pytest suite.

## Stage 10: Risk Scoring (`TASK-091` – `TASK-100`)
- `TASK-091` | `feat(risk): design weighted multi-signal scoring formula with override guardrails` | Document & validate signal weights.
- `TASK-092` | `feat(risk): implement Safe / Low, Suspicious / Medium, and High Risk tier classification` | Test boundary scores (29, 30, 64, 65).
- `TASK-093` | `feat(risk): implement explicit separation of ML Statistical Confidence vs Security Certainty` | Verify distinct fields & explanatory notes.
- `TASK-094` | `feat(risk): implement high-severity override rules (executable attachment, credential URL + fail)` | Test deterministic escalation on critical threats.
- `TASK-095` | `feat(risk): generate prioritized human-readable reasons and remediation recommendations` | Verify actionable guidance per risk tier.
- `TASK-096` | `feat(orchestrator): build AnalysisOrchestrator coordinating parser, ML, URL, phishing, risk, DB` | Test complete pipeline from raw email to DB record.
- `TASK-097` | `feat(orchestrator): ensure idempotent content hashing and per-analysis latency tracking` | Verify `processing_ms` and SHA-256 tracking.
- `TASK-098` | `feat(api): implement POST /api/v1/analysis/text and POST /api/v1/analysis/eml` | Test REST analysis submission & validation.
- `TASK-099` | `feat(api): implement GET /api/v1/analysis/{uuid} detailed breakdown endpoint` | Test full JSON evidence retrieval & ownership checks.
- `TASK-100` | `test(risk): test edge cases where ML confidence disagrees with heuristic security certainty` | Run risk scoring & orchestrator tests.

## Stage 11: Dashboard Development (`TASK-101` – `TASK-110`)
- `TASK-101` | `feat(dashboard): implement DashboardService KPI totals (total, spam, phishing, legit)` | Test accurate user-scoped & global aggregations.
- `TASK-102` | `feat(dashboard): implement risk distribution breakdown queries (Low/Medium/High)` | Test empty-state and populated aggregations.
- `TASK-103` | `feat(dashboard): implement daily detection trend time-series query (last 14/30 days)` | Test gap-filling for zero-volume days.
- `TASK-104` | `feat(dashboard): implement top triggered threat-indicator category statistics` | Test signal grouping queries.
- `TASK-105` | `feat(dashboard): implement recent email analysis summary feed query` | Test sorting and limit constraints.
- `TASK-106` | `feat(api): expose GET /api/v1/dashboard/summary endpoint` | Test dashboard REST schema & auth guard.
- `TASK-107` | `feat(ui): create dashboard.html KPI cards, recent table, and chart containers` | Verify responsive Bootstrap 5 grid layout.
- `TASK-108` | `feat(js): build dashboard.js with Chart.js donut, line trend, and threat bar charts` | Verify Chart.js theme-aware rendering.
- `TASK-109` | `feat(ui): add live empty-state onboarding prompts and quick-analyze shortcut` | Verify clean UX for new accounts.
- `TASK-110` | `test(dashboard): verify KPI accuracy against mixed spam, phishing, and legitimate records` | Run dashboard service & API tests.

## Stage 12: Frontend Integration (`TASK-111` – `TASK-120`)
- `TASK-111` | `feat(ui): build theme.css and theme.js supporting persistent Dark & Light cybersecurity themes` | Verify CSS custom properties & localStorage toggle.
- `TASK-112` | `feat(ui): build base.html with responsive sidebar navigation, topbar, and alert toasts` | Verify active-route highlighting across pages.
- `TASK-113` | `feat(ui): build landing.html SaaS hero, capability matrix, and security architecture highlights` | Verify landing page responsiveness & links.
- `TASK-114` | `feat(ui): build login.html and register.html with client/server validation feedback` | Verify CSRF tokens & password feedback.
- `TASK-115` | `feat(ui): build analyze.html supporting raw text paste and drag-and-drop .eml upload` | Verify loading spinner & interactive results panel.
- `TASK-116` | `feat(ui): build spam_results.html displaying ML model comparison metrics and token attribution` | Verify real metrics table & Chart.js comparison.
- `TASK-117` | `feat(ui): build phishing_analysis.html detailing URL inspection, header auth, and social cues` | Verify defanged URL table & cue badges.
- `TASK-118` | `feat(ui): build about.html and contact.html connected to POST /api/v1/contact` | Test contact inquiry submission & persistence.
- `TASK-119` | `feat(js): implement api_client.js with automatic CSRF header injection and error handling` | Verify unified fetch error handling.
- `TASK-120` | `test(web): verify all 12 HTML pages return 200/302 cleanly with expected templates` | Run web route integration tests.

## Stage 13: Reporting (`TASK-121` – `TASK-130`)
- `TASK-121` | `feat(reports): implement ReportService paginated analysis history with search & risk filters` | Test filter combinations (risk, prediction, query).
- `TASK-122` | `feat(reports): implement detailed single-email report assembler with evidence & guidance` | Test complete report rendering data.
- `TASK-123` | `feat(reports): implement CSV export service with RFC 4180 quoting & formula sanitization` | Test `=cmd|`, `+`, `-`, `@` neutralization.
- `TASK-124` | `feat(reports): implement JSON evidence bundle export for SOC triage handoff` | Test schema completeness of exported JSON.
- `TASK-125` | `feat(api): expose GET /api/v1/reports, /{uuid}, /export/csv, and DELETE /{uuid}` | Test user isolation & export headers.
- `TASK-126` | `feat(ui): build history.html searchable/filterable table with pagination & delete modal` | Verify history interaction flow.
- `TASK-127` | `feat(ui): build reports.html individual inspection view with print/CSV/JSON export controls` | Verify report inspection & confidence/certainty panel.
- `TASK-128` | `feat(js): build history_reports.js handling async filters, confirmations, and downloads` | Verify CSV download trigger.
- `TASK-129` | `feat(audit): log report exports and analysis deletions to AuditLog` | Verify audit entries on export/delete.
- `TASK-130` | `test(reports): write integration and API tests for filtering, ownership, and CSV safety` | Run reporting pytest suite.

## Stage 14: Admin Functionality (`TASK-131` – `TASK-140`)
- `TASK-131` | `feat(admin): implement AdminService user listing, role toggle, and active/suspend controls` | Test self-demotion & last-admin lockout guards.
- `TASK-132` | `feat(admin): implement system-wide detection statistics and model registry inspection` | Test active model switching & metrics retrieval.
- `TASK-133` | `feat(admin): implement global detection history and audit log viewer with filters` | Test pagination and action filtering.
- `TASK-134` | `feat(admin): implement contact inquiry triage management (open/reviewed/resolved)` | Test status transitions.
- `TASK-135` | `feat(admin): implement application monitoring metrics (DB counts, error/rate counters, uptime)` | Test monitoring snapshot endpoint.
- `TASK-136` | `feat(api): expose /api/v1/admin/* endpoints guarded by require_admin RBAC` | Verify non-admin 403 enforcement.
- `TASK-137` | `feat(ui): build admin.html with user governance, ML model table, audit stream, and inquiries` | Verify admin panel tabs and forms.
- `TASK-138` | `feat(js): build admin.js for async role/status updates, model activation, and log refresh` | Verify admin interactive updates.
- `TASK-139` | `feat(cli): build scripts/seed_data.py for safe local admin and demo sample seeding` | Test idempotent CLI execution.
- `TASK-140` | `test(admin): test RBAC authorization, user lifecycle, and model switch workflows` | Run admin pytest suite.

## Stage 15: Security Improvements (`TASK-141` – `TASK-150`)
- `TASK-141` | `sec(xss): audit all Jinja2 templates and JS DOM sinks against stored XSS` | Test script tags in subject/sender/URL fields.
- `TASK-142` | `sec(sqli): verify parameterized SQLAlchemy ORM queries across all search/filter routes` | Test SQL injection payloads in search inputs.
- `TASK-143` | `sec(csv): harden CSV cell escaping for tabs, carriage returns, and formula prefixes` | Unit-test edge payloads like `\t=1+1`.
- `TASK-144` | `sec(upload): enforce strict magic/header heuristics and MIME part limits on .eml uploads` | Test disguised binary executable rejection.
- `TASK-145` | `sec(csrf): verify CSRF enforcement on all state-changing API and web routes` | Test unauthenticated & cross-origin rejection.
- `TASK-146` | `sec(auth): add timing-safe verification on unknown usernames to prevent enumeration` | Test consistent login failure behavior.
- `TASK-147` | `sec(headers): verify strict Content-Security-Policy and no external beacon loading` | Inspect HTTP security headers in tests.
- `TASK-148` | `sec(secrets): add startup warning when default dev secret keys are active outside dev/test` | Test config validator behavior.
- `TASK-149` | `sec(logging): verify sensitive credential and token redaction across exception logs` | Test log output assertions.
- `TASK-150` | `test(sec): implement dedicated security hardening test suite` | Run `tests/api/test_security_hardening.py`.

## Stage 16: Testing (`TASK-151` – `TASK-160`)
- `TASK-151` | `test(fixtures): configure isolated tmp SQLite DB, TestClient, and user/admin fixtures` | Verify fast test isolation in `conftest.py`.
- `TASK-152` | `test(unit): complete unit tests for password, session, CSRF, sanitizer, and upload guard` | Achieve high branch coverage on `app/security/`.
- `TASK-153` | `test(unit): complete unit tests for RFC 5322 parsing, headers, and attachment entropy` | Verify parser edge cases.
- `TASK-154` | `test(unit): complete unit tests for URL analyzer, punycode, typosquatting, and defanging` | Verify URL rule precision.
- `TASK-155` | `test(unit): complete unit tests for phishing cues, risk scoring, and certainty rules` | Verify composite score stability.
- `TASK-156` | `test(unit): complete unit tests for dataset cleaner, TF-IDF pipeline, and model predictor` | Verify ML pipeline contracts.
- `TASK-157` | `test(integration): test multi-step registration, login, analysis, report, and logout flow` | Verify session persistence end-to-end.
- `TASK-158` | `test(api): test all REST endpoints for valid payloads, 422 validation errors, and 404s` | Verify API contract compliance.
- `TASK-159` | `test(errors): test custom error handlers, rate limiting 429s, and oversized payload 413s` | Verify resilience under malformed requests.
- `TASK-160` | `test(ci): run full pytest -v with coverage reporting and fix any edge defects` | Confirm 100% test pass rate.

## Stage 17: Performance Optimization (`TASK-161` – `TASK-170`)
- `TASK-161` | `perf(ml): cache loaded scikit-learn pipeline and vectorizer in thread-safe singleton` | Benchmark repeat prediction latency.
- `TASK-162` | `perf(db): add composite indexes on (user_id, created_at) and (risk_level, created_at)` | Verify query plan efficiency.
- `TASK-163` | `perf(db): optimize dashboard & report aggregations using SQL COUNT/GROUP BY` | Eliminate unnecessary full-row hydration.
- `TASK-164` | `perf(url): precompile regex patterns at module load for URL & keyword scanners` | Verify zero per-request regex recompilation.
- `TASK-165` | `perf(parser): bound URL extraction count and HTML BeautifulSoup text scan size` | Test worst-case large email latency.
- `TASK-166` | `perf(static): add cache headers for static CSS/JS assets and defer non-critical JS` | Verify clean asset loading.
- `TASK-167` | `perf(ml): optimize sparse TF-IDF matrix token attribution without dense full-vocab copy` | Verify low memory footprint on inference.
- `TASK-168` | `perf(pagination): enforce bounded page sizes and keyset/offset safeguards on history` | Test large-history query pagination.
- `TASK-169` | `perf(rate): prune expired rate-limiter timestamps periodically to avoid memory growth` | Unit-test rate limiter memory bounding.
- `TASK-170` | `test(perf): verify sub-second single-email analysis execution in benchmark test` | Run performance smoke assertions.

## Stage 18: Documentation (`TASK-171` – `TASK-180`)
- `TASK-171` | `docs(readme): write comprehensive README.md with features, architecture, and quickstart` | Review README accuracy against code.
- `TASK-172` | `docs(api): document all REST endpoints, auth flows, schemas, and status codes` | Cross-check `docs/API_DOCUMENTATION.md` with OpenAPI.
- `TASK-173` | `docs(ml): write docs/ML_PIPELINE.md detailing preprocessing, algorithms, and metrics` | Include actual trained metric numbers.
- `TASK-174` | `docs(data): write docs/DATASET_GUIDE.md with sources, licenses, and ethical usage notes` | Verify license citations match downloaded corpora.
- `TASK-175` | `docs(sec): write docs/SECURITY_DESIGN.md covering threat model and defensive controls` | Verify all implemented controls documented.
- `TASK-176` | `docs(test): write docs/TESTING_GUIDE.md covering pytest markers, fixtures, and security tests` | Verify commands match `pyproject.toml`.
- `TASK-177` | `docs(deploy): write docs/DEPLOYMENT.md for Gunicorn/Uvicorn, PostgreSQL, Nginx, Docker` | Verify env vars match `app/config.py`.
- `TASK-178` | `docs(github): write docs/GITHUB_WORKFLOW.md explaining branches, PRs, and gh CLI auth steps` | Verify instructions are crystal clear.
- `TASK-179` | `docs(comments): audit inline code comments across app/ and scripts/ (>=200 meaningful)` | Run `scripts/project_metrics.py` verification.
- `TASK-180` | `docs(changelog): update CHANGELOG.md with verified release notes and artifact summary` | Verify accurate changelog entries.

## Stage 19: Deployment (`TASK-181` – `TASK-190`)
- `TASK-181` | `build(docker): author multi-stage production Dockerfile with non-root user` | Validate Dockerfile syntax & security directives.
- `TASK-182` | `build(compose): author docker-compose.yml with web service and PostgreSQL service` | Verify PostgreSQL env wiring & healthchecks.
- `TASK-183` | `build(env): validate .env.example completeness against app/config.py Settings` | Run automated env key parity check.
- `TASK-184` | `feat(cli): verify database bootstrap works against both SQLite and PostgreSQL URL formats` | Test URL scheme configuration logic.
- `TASK-185` | `feat(ml): ensure graceful startup warning and fallback behavior if model dir is empty` | Test `/health` readiness when unseeded vs seeded.
- `TASK-186` | `build(scripts): add scripts/project_metrics.py to verify LOC and comment counts` | Verify exact source metrics reporting.
- `TASK-187` | `chore(clean): verify .gitignore excludes .venv, *.db, .env, and large raw downloads` | Run `git status` and check untracked files.
- `TASK-188` | `build(static): verify all frontend static assets resolve without CDN breakage fallback` | Test local static asset routes.
- `TASK-189` | `build(smoke): start live Uvicorn instance and verify landing, login, health, and API docs` | Verify HTTP 200 responses on live server.
- `TASK-190` | `docs(deploy): document production secret rotation, TLS termination, and DB backup steps` | Review `docs/DEPLOYMENT.md`.

## Stage 20: Final Quality Assurance (`TASK-191` – `TASK-200`)
- `TASK-191` | `qa(loc): verify project exceeds 5,000 meaningful original LOC without duplication` | Run `scripts/project_metrics.py` and inspect output.
- `TASK-192` | `qa(comments): verify >= 200 meaningful comments explaining logic, ML, and security` | Run comment audit across source tree.
- `TASK-193` | `qa(ml): verify trained model artifacts, manifest hashes, and non-fabricated metrics` | Inspect `models/model_manifest.json` & DB registry.
- `TASK-194` | `qa(ui): verify all 12 web pages render cleanly in Dark and Light theme modes` | Verify template assertions and CSS tokens.
- `TASK-195` | `qa(e2e): verify end-to-end sample .eml upload -> spam/phish/risk -> report -> CSV export` | Run end-to-end integration test.
- `TASK-196` | `qa(admin): verify admin dashboard user management, model metrics, and audit trail` | Run admin QA checklist.
- `TASK-197` | `qa(sec): verify untrusted URL defanging, no attachment execution, and CSRF protection` | Run security QA suite.
- `TASK-198` | `qa(tests): execute full pytest -v suite cleanly with zero failures or skipped assertions` | Record exact pytest output.
- `TASK-199` | `qa(git): verify clean git history, zero empty/artificial commits, and roadmap parity` | Inspect `git log` & roadmap status.
- `TASK-200` | `qa(release): tag v1.0.0 milestone locally and prepare GitHub push/PR summary` | Produce final verification report.
