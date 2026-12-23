# Contributing Guidelines

Thank you for contributing to the **Intelligent Email Spam and Phishing Detection System**.

## Branching & Pull Request Workflow

1. Review the task backlog in [PR_ROADMAP.md](docs/roadmap/PR_ROADMAP.md) and [COMMIT_ROADMAP.md](docs/roadmap/COMMIT_ROADMAP.md).
2. Create a feature branch from `main` matching the roadmap task:
   ```bash
   git checkout main
   git pull origin main
   git checkout -b feat/task-XXX-short-description
   ```
3. Implement clean, modular code with meaningful inline comments explaining non-obvious business logic, ML operations, or security decisions.
4. Add or update unit, integration, and API tests under `tests/`.
5. Run the test suite before committing:
   ```bash
   pytest -v
   ```
6. Write descriptive commit messages referencing the task ID (e.g., `feat(ml): implement leakage-free TF-IDF pipeline [TASK-062]`).
7. Open a Pull Request using `.github/pull_request_template.md`, ensure all review checklist items and acceptance criteria pass, and request review.

## Code Standards
- Follow PEP 8 and type-annotate public functions and Pydantic schemas.
- Never hardcode secrets, credentials, or fabricated ML metrics.
- Treat all email inputs, headers, URLs, and attachments as untrusted input.
- Never commit `.env`, `.db`, or large raw dataset files.
