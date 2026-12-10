<div align="center">
  <h1>🩺 RepoPulse</h1>
  <p><strong>Zero-Dependency Repository Health Auditor, Security Scanner &amp; Automated PR Review Assistant</strong></p>
  <p>
    <a href="https://am-mirzanejad.github.io/RepoPulse/"><img src="https://img.shields.io/badge/Live_Web_Auditor-Try_in_Browser-0EA5E9?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Live Web Auditor" /></a>
    <img src="https://img.shields.io/badge/Python-3.10%2B-0F294A?style=for-the-badge&logo=python&logoColor=38BDF8" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Dependencies-Zero-10B981?style=for-the-badge" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/License-MIT-0EA5E9?style=for-the-badge" alt="MIT License" />
  </p>
</div>

---

## ✨ What RepoPulse Does

- 🔒 **Security & Secret Scan:** Detects hardcoded API tokens (`GitHub`, `AWS`, `Google`, `OpenAI`, `Private Keys`) and unsafe code patterns (`eval`, `exec`, `innerHTML`, `dangerouslySetInnerHTML`, `shell=True`).
- 🧪 **Tests & CI Health:** Evaluates CI workflow presence and test-to-source ratio.
- 📚 **Docs & Community Readiness:** Checks for `README.md`, `LICENSE`, `CONTRIBUTING.md`, Issue forms, and PR templates.
- 🧹 **Code Hygiene:** Flags oversized tracked files, leftover `console.log`/`debugger`, and high `TODO/FIXME` density.
- 🤖 **PR & Code Review Assistant:** Analyzes `git diff` (`XS`–`XL`, risk level, affected modules) and posts/updates a sticky PR review comment in GitHub Actions.
- 📊 **Multi-Format Output:** Terminal **Markdown**, **JSON**, **SARIF 2.1.0** (GitHub Code Scanning), **SVG Health Badge**, and an **Interactive Dark-Navy HTML Dashboard**.
- 🌐 **Live Browser Auditor:** Test any public GitHub repository directly at [am-mirzanejad.github.io/RepoPulse](https://am-mirzanejad.github.io/RepoPulse/).
- ⚙️ **Custom Config (`.repopulse.json`):** Configure `ignore_paths` and `disable_rules` per repository.

---

## 🚀 Quick Start (CLI)

```bash
git clone https://github.com/AM-mirzanejad/RepoPulse.git
cd RepoPulse
pip install -e .

# Audit any repository and generate an HTML dashboard + SVG badge
repopulse audit . --format html --output repopulse-report.html --badge repopulse-badge.svg

# Enforce a minimum quality gate in CI
repopulse audit . --fail-under 85

# Analyze a Pull Request diff locally
repopulse pr --base main --head HEAD
```

---

## ⚡ Use as a GitHub Action

### 1. Automated PR Review Assistant
Add `.github/workflows/repopulse-pr.yml` to any repository:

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

### 2. Repository Health Gate
```yaml
- uses: actions/checkout@v4
- uses: AM-mirzanejad/RepoPulse@main
  with:
    mode: audit
    fail-under: "80"
```

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```
