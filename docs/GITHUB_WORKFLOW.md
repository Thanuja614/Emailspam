# GitHub Workflow & Manual Remote Setup Guide (`docs/GITHUB_WORKFLOW.md`)

## 1. Local Repository & Roadmap Traceability

This repository maintains:
- [COMMIT_ROADMAP.md](roadmap/COMMIT_ROADMAP.md): 200 distinct commit tasks organized across 20 stages.
- [PR_ROADMAP.md](docs/roadmap/PR_ROADMAP.md): 200 distinct Pull Request specifications with branches, descriptions, test expectations, checklists, and acceptance criteria.

Local commits follow conventional prefixes (`feat`, `sec`, `test`, `docs`, `perf`, `build`, `chore`) referencing roadmap task IDs. Remote GitHub Pull Requests are never marked merged unless genuinely opened, reviewed, and merged on GitHub.

## 2. Manual GitHub Authorization & Remote Setup

If GitHub CLI (`gh`) is not authenticated or the remote repository does not yet exist on your GitHub account, perform these manual steps:

1. **Authenticate GitHub CLI**:
   ```bash
   gh auth login
   ```
   Follow the interactive browser/OAuth prompt to authorize your GitHub account (`Thanuja614` or your target account).

2. **Create the Remote Repository & Push `main`**:
   ```bash
   gh repo create email-spam-phishing-detector --public --source=. --remote=origin --push
   ```
   *(Or create `email-spam-phishing-detector` on github.com and run:*
   ```bash
   git remote add origin https://github.com/<your-username>/email-spam-phishing-detector.git
   git push -u origin main
   ```
   *)*

3. **Create Feature Branches & Genuine Pull Requests**:
   To execute tasks from `PR_ROADMAP.md` as genuine GitHub PRs:
   ```bash
   git checkout -b feat/task-XXX-feature-name
   # Make and test changes:
   pytest -v
   git add <changed-files>
   git commit -m "feat(scope): descriptive summary [TASK-XXX]"
   git push -u origin feat/task-XXX-feature-name
   gh pr create --title "PR-XXX: <Title>" --body-file .github/pull_request_template.md
   ```
   Review checks on GitHub, merge via the GitHub UI or `gh pr merge --squash`, and only then update that PR's status in `PR_ROADMAP.md` to `Merged on GitHub`.
