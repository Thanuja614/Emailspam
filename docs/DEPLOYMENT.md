# Deployment Guide (`docs/DEPLOYMENT.md`)

## 1. Local Development Deployment (SQLite)

1. Create and activate a virtual environment (`Python 3.11+`):
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and customize secrets:
   ```bash
   cp .env.example .env
   ```
4. Download open-licensed datasets and train ML models:
   ```bash
   python scripts/download_datasets.py
   python scripts/train_models.py
   ```
5. Apply Alembic schema migrations (optional for PostgreSQL/existing DBs; `init_db()` also initializes tables cleanly):
   ```bash
   alembic upgrade head
   ```
6. Optionally seed an initial admin account and sample analyses:
   ```bash
   python scripts/seed_data.py
   ```
7. Start the ASGI server:
   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

## 2. Production Deployment (PostgreSQL + Docker Compose)

SentinelMail validates production security settings at boot (`APP_ENV=production` refuses placeholder secrets and `DEBUG=true`).

1. Generate strong cryptographic keys (64+ hex characters):
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
2. Export environment variables or create `.env`:
   - `APP_ENV=production`
   - `DEBUG=false`
   - `COOKIE_SECURE=true` (when served behind HTTPS Nginx/Traefik/ALB)
   - `SECRET_KEY=<64-char-random>`
   - `CSRF_SECRET_KEY=<64-char-random>`
   - `DATABASE_URL=postgresql+psycopg://espd_user:<strong-password>@postgres:5432/espd_db`
3. Launch with Docker Compose:
   ```bash
   docker compose up --build -d
   ```

## 3. Reverse Proxy & Operational Runbook

- **TLS Termination**: Place Nginx or a cloud load balancer in front of Uvicorn (`port 8000`) forwarding `X-Forwarded-Proto: https`.
- **Database Backups**: Schedule `pg_dump -Fc espd_db > backup_$(date +%F).dump` for PostgreSQL or snapshot SQLite cleanly via `sqlite3 espd_local.db ".backup backup.db"`.
- **Secret Rotation**: Rotate `SECRET_KEY` and `CSRF_SECRET_KEY` during maintenance windows (invalidating existing signed cookies cleanly).
- **Health Monitoring**: Poll `GET /api/v1/health` and assert `status == "healthy"`, `database_connected == true`, and `ml_model_loaded == true`.
