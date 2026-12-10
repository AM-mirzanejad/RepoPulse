"""Full-repository health, security, documentation, CI, and hygiene scanner."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

IGNORE_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
}

TEXT_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".yml", ".yaml",
    ".md", ".tex", ".sh", ".bash", ".html", ".css", ".toml", ".env", ".txt",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI-style Secret", re.compile(r"\bsk-[A-Za-z0-9]{24,}\b")),
]

UNSAFE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Dynamic eval()", re.compile(r"\beval\s*\(")),
    ("Dynamic exec()", re.compile(r"\bexec\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("Direct innerHTML assignment", re.compile(r"\.innerHTML\s*=")),
    ("subprocess shell=True", re.compile(r"shell\s*=\s*True")),
]

DEBUG_PATTERN = re.compile(r"\b(?:console\.log|debugger)\b")
TODO_PATTERN = re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b")


@dataclass
class Finding:
    severity: str  # HIGH | MEDIUM | LOW
    category: str  # Security | Tests & CI | Docs & Community | Hygiene
    file: str
    message: str


@dataclass
class AuditReport:
    repo_name: str
    total_files: int = 0
    total_loc: int = 0
    source_files: int = 0
    test_files: int = 0
    workflow_files: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    pillar_scores: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    overall_score: int = 100
    grade: str = "A+"


def compute_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def is_test_file(rel_path: str) -> bool:
    low = rel_path.lower()
    name = Path(low).name
    return (
        "test" in low
        or "spec" in low
        or name.startswith("test_")
        or name.endswith(("_test.py", ".test.ts", ".test.tsx", ".spec.ts", ".spec.js"))
    )


def load_config(root: Path) -> dict:
    cfg_path = root / ".repopulse.json"
    if cfg_path.is_file():
        try:
            return json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def is_ignored(rel_path: str, ignore_patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel_path, pat) for pat in ignore_patterns)


def scan_repository(root: Path) -> AuditReport:
    root = root.resolve()
    cfg = load_config(root)
    ignore_patterns: list[str] = list(cfg.get("ignore_paths") or [])
    disabled_rules: set[str] = {str(r).lower() for r in (cfg.get("disable_rules") or [])}
    report = AuditReport(repo_name=root.name)

    security_score = 100
    tests_ci_score = 0
    docs_score = 0
    hygiene_score = 100

    has_readme = False
    has_license = False
    has_contributing = False
    has_issue_template = False
    has_pr_template = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if ignore_patterns and is_ignored(rel, ignore_patterns):
                continue
            report.total_files += 1

            low_rel = rel.lower()
            if low_rel == "readme.md":
                has_readme = True
            elif low_rel.startswith("license"):
                has_license = True
            elif low_rel == "contributing.md":
                has_contributing = True
            elif low_rel.startswith(".github/issue_template/"):
                has_issue_template = True
            elif low_rel == ".github/pull_request_template.md":
                has_pr_template = True

            if low_rel.startswith(".github/workflows/") and low_rel.endswith((".yml", ".yaml")):
                report.workflow_files += 1

            size_kb = fpath.stat().st_size // 1024
            if size_kb > 500 and not low_rel.endswith((".pdf", ".png", ".jpg", ".gif", ".docx")):
                hygiene_score -= 10
                report.findings.append(
                    Finding("MEDIUM", "Hygiene", rel, f"Large file ({size_kb} KB) tracked in repository.")
                )

            ext = fpath.suffix.lower()
            if ext not in TEXT_EXTS:
                continue

            if ext in (".py", ".ts", ".tsx", ".js", ".jsx"):
                lang = {".py": "Python", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript"}[ext]
                report.languages[lang] = report.languages.get(lang, 0) + 1
                if is_test_file(rel):
                    report.test_files += 1
                else:
                    report.source_files += 1

            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            lines = text.splitlines()
            report.total_loc += len(lines)

            # Skip self-definition files and docs for code-pattern scanning
            if rel.endswith(("scanner.py", "pr_review.py")) or is_test_file(rel) or ext == ".md":
                continue

            if "secrets" not in disabled_rules:
                for label, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        security_score -= 35
                        report.findings.append(
                            Finding("HIGH", "Security", rel, f"Potential hardcoded {label} detected.")
                        )

            if "unsafe" not in disabled_rules:
                for label, pat in UNSAFE_PATTERNS:
                    if pat.search(text):
                        security_score -= 10
                        report.findings.append(
                            Finding("MEDIUM", "Security", rel, f"Unsafe pattern `{label}` found.")
                        )

            if ext in (".ts", ".tsx", ".js", ".jsx") and DEBUG_PATTERN.search(text):
                hygiene_score -= 4
                report.findings.append(
                    Finding("LOW", "Hygiene", rel, "Debug statement (`console.log` / `debugger`) present.")
                )

            todo_count = len(TODO_PATTERN.findall(text))
            if todo_count >= 3:
                hygiene_score -= 4
                report.findings.append(
                    Finding("LOW", "Hygiene", rel, f"Contains {todo_count} `TODO/FIXME` markers.")
                )

    # Docs & Community scoring (0-100)
    if has_readme:
        docs_score += 40
    else:
        report.findings.append(Finding("HIGH", "Docs & Community", "README.md", "Missing `README.md`."))

    if has_license:
        docs_score += 20
    else:
        report.findings.append(Finding("MEDIUM", "Docs & Community", "LICENSE", "Missing `LICENSE` file."))

    if has_contributing:
        docs_score += 15
    else:
        report.findings.append(Finding("LOW", "Docs & Community", "CONTRIBUTING.md", "Add `CONTRIBUTING.md` for contributors."))

    if has_issue_template:
        docs_score += 15
    else:
        report.findings.append(Finding("LOW", "Docs & Community", ".github/ISSUE_TEMPLATE/", "Add Issue templates."))

    if has_pr_template:
        docs_score += 10
    else:
        report.findings.append(Finding("LOW", "Docs & Community", ".github/PULL_REQUEST_TEMPLATE.md", "Add PR template."))

    # Tests & CI scoring (0-100)
    if report.workflow_files > 0:
        tests_ci_score += 40
    else:
        report.findings.append(Finding("MEDIUM", "Tests & CI", ".github/workflows/", "No GitHub Actions CI workflow found."))

    if report.test_files > 0:
        tests_ci_score += 35
        ratio = report.test_files / max(1, report.source_files)
        if ratio >= 0.25:
            tests_ci_score += 25
        elif ratio >= 0.1:
            tests_ci_score += 15
    else:
        report.findings.append(Finding("HIGH", "Tests & CI", "tests/", "No automated test files detected."))

    security_score = max(0, min(100, security_score))
    tests_ci_score = max(0, min(100, tests_ci_score))
    docs_score = max(0, min(100, docs_score))
    hygiene_score = max(0, min(100, hygiene_score))

    report.pillar_scores = {
        "Security": security_score,
        "Tests & CI": tests_ci_score,
        "Docs & Community": docs_score,
        "Hygiene": hygiene_score,
    }
    overall = round(
        security_score * 0.35
        + tests_ci_score * 0.25
        + docs_score * 0.20
        + hygiene_score * 0.20
    )
    report.overall_score = overall
    report.grade = compute_grade(overall)
    return report
