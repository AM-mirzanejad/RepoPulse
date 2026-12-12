<div align="center">
  <h1>🩺 RepoPulse</h1>
  <p><strong>Zero-Dependency Repository Health Auditor, AST Complexity Analyzer, Supply-Chain Scanner &amp; Automated PR Review Assistant</strong></p>
  <p>
    <a href="https://am-mirzanejad.github.io/RepoPulse/"><img src="https://img.shields.io/badge/Live_Web_Auditor-Try_in_Browser-0EA5E9?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Live Web Auditor" /></a>
    <img src="https://img.shields.io/badge/Python-3.10%2B-0F294A?style=for-the-badge&logo=python&logoColor=38BDF8" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Dependencies-Zero-10B981?style=for-the-badge" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/SARIF-2.1.0-F59E0B?style=for-the-badge&logo=github&logoColor=white" alt="SARIF 2.1.0" />
    <img src="https://img.shields.io/badge/License-MIT-0EA5E9?style=for-the-badge" alt="MIT License" />
    <img src="https://komarev.com/ghpvc/?username=AM-mirzanejad-RepoPulse&label=Repo+Views&color=0F294A&style=for-the-badge" alt="Repo Views" />
    <a href="https://github.com/AM-mirzanejad/RepoPulse/graphs/traffic"><img src="https://img.shields.io/badge/Traffic-Insights-10B981?style=for-the-badge&logo=github" alt="Traffic Insights" /></a>
  </p>
</div>

---

## 📖 About RepoPulse

**RepoPulse** is a fast, zero-dependency Python CLI, GitHub Action, and browser-based repository auditor built for engineering teams and open-source maintainers. It runs completely on Python 3.10+ standard library modules (`ast`, `json`, `urllib`, `subprocess`) so it executes in milliseconds in any CI pipeline without `pip` bloat.

### 5-Pillar Health Scoring (`0–100` → `A+` to `F`)

| Pillar | Weight | What It Audits |
| :--- | :---: | :--- |
| **Security** | **30%** | Hardcoded secrets (`GitHub PAT`, `AWS`, `Google`, `Slack`, `Stripe`, `Private Keys`), Shannon entropy credential checks, SQL f-string interpolation, `eval`/`exec`, `innerHTML`, `dangerouslySetInnerHTML`, `pickle.loads`, `shell=True`, `.env` protection |
| **Maintainability** | **20%** | Python AST **Cyclomatic Complexity**, function LOC, nesting depth, silent `except: pass` blocks, TypeScript `any` density, debug leftovers, oversized tracked files |
| **Tests & CI** | **20%** | GitHub Actions workflow presence and automated test-to-source file ratio |
| **Dependencies** | **15%** | Lockfile presence (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`), unpinned dependencies in `package.json` & `requirements*.txt` |
| **Docs & Community** | **15%** | `README.md`, `LICENSE`, `CONTRIBUTING.md`, `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` |

Plus **Git Telemetry** (`90d` commit velocity, **Bus Factor**, **Code Churn Hotspots**, and **Conventional Commits %**).

---

## 🚀 Quick Start (CLI)

```bash
git clone https://github.com/AM-mirzanejad/RepoPulse.git
cd RepoPulse
pip install -e .

# Audit repository and generate interactive HTML dashboard + SVG health badge
repopulse audit . --format html --output repopulse-report.html --badge repopulse-badge.svg

# Export SARIF 2.1.0 for GitHub Code Scanning
repopulse audit . --format sarif --output repopulse.sarif

# Filter by severity, ignore paths, and enforce a CI quality gate
repopulse audit . --min-severity MEDIUM --ignore "vendor/*" --fail-under 85

# Analyze a Pull Request diff locally with exact file:line tracking
repopulse pr --base main --head HEAD
```

### Inline Suppression & Configuration

- Suppress an intentional line with `# repopulse-ignore` (Python/Shell) or `// repopulse-ignore` (JS/TS).
- Customize repository-wide rules with `.repopulse.json`:

```json
{
  "ignore_paths": ["vendor/*", "dist/*"],
  "disable_rules": []
}
```

---

## ⚡ GitHub Actions Integration

### 1. Automated PR & Code Review Assistant
```yaml
name: RepoPulse PR Review
on:
  pull_request:
    types: [opened, synchronize, reopened]
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: AM-mirzanejad/RepoPulse@main
        with:
          mode: pr
          post-comment: "true"
```

### 2. Repository Health Gate + Step Summary
```yaml
- uses: actions/checkout@v4
- uses: AM-mirzanejad/RepoPulse@main
  with:
    mode: audit
    fail-under: "85"
```

---

## 🧩 Architecture

- `src/repopulse/scanner.py` — 5-pillar orchestrator, line-accurate security & entropy scanner, `.repopulse.json` loader
- `src/repopulse/openssf.py` — OpenSSF Scorecard & Repolinter-inspired CI workflow (`Token-Permissions`, `Pwn-Request`, `Script Injection`, `Pinned-Dependencies`) & binary artifact checks
- `src/repopulse/complexity.py` — Python `ast` cyclomatic complexity, nesting depth, silent `except` & TS/JS analyzer
- `src/repopulse/deps.py` — `package.json`, `requirements*.txt`, `pyproject.toml`, lockfile & `.env` supply-chain auditor
- `src/repopulse/git_stats.py` — 90-day commit velocity, Bus Factor, code churn hotspots & Conventional Commits
- `src/repopulse/pr_review.py` — Hunk-line diff analyzer, workflow/dependency change alerts & sticky PR comments
- `src/repopulse/reporters.py` — Markdown, JSON, SARIF 2.1.0, SVG Badge, Step Summary & filterable HTML dashboard
- `docs/index.html` — Live browser-based GitHub Repository Auditor hosted on GitHub Pages

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```
