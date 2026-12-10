"""Deep repository health, security, complexity, dependency, and git telemetry scanner."""

from __future__ import annotations

import fnmatch
import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .complexity import ComplexityHotspot, analyze_python_ast, analyze_ts_js
from .deps import DependencyReport, audit_dependencies
from .git_stats import GitTelemetry, analyze_git_history
from .openssf import audit_workflow_file, is_binary_artifact

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".pytest_cache", "coverage",
}

TEXT_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".yml", ".yaml",
    ".md", ".tex", ".sh", ".bash", ".html", ".css", ".toml", ".env", ".txt",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe Live Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI-style Secret", re.compile(r"\bsk-[A-Za-z0-9]{24,}\b")),
]

UNSAFE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Dynamic eval()", re.compile(r"\beval\s*\(")),
    ("Dynamic exec()", re.compile(r"\bexec\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("Direct innerHTML assignment", re.compile(r"\.innerHTML\s*=")),
    ("subprocess shell=True", re.compile(r"shell\s*=\s*True")),
    ("os.system() command execution", re.compile(r"\bos\.system\s*\(")),
    ("Unsafe pickle.loads()", re.compile(r"\bpickle\.loads\s*\(")),
    ("SQL f-string interpolation", re.compile(r"""(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*\{[^}]+\}""", re.IGNORECASE)),
]

DEBUG_PATTERN = re.compile(r"\b(?:console\.log|debugger)\b")
TODO_PATTERN = re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b")
ASSIGN_SECRET_RE = re.compile(r"""(?:api_key|secret|token|password|passwd)\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{16,})["']""", re.IGNORECASE)


@dataclass
class Finding:
    severity: str  # HIGH | MEDIUM | LOW
    category: str  # Security | Maintainability | Tests & CI | Dependencies | Docs & Community
    file: str
    message: str
    line: int = 1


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
    complexity_hotspots: list[ComplexityHotspot] = field(default_factory=list)
    dependencies: DependencyReport = field(default_factory=DependencyReport)
    git_telemetry: GitTelemetry = field(default_factory=GitTelemetry)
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


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) / len(s) for ch in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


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


def scan_repository(
    root: Path,
    extra_ignores: list[str] | None = None,
    min_severity: str = "LOW",
) -> AuditReport:
    root = root.resolve()
    cfg = load_config(root)
    ignore_patterns: list[str] = list(cfg.get("ignore_paths") or []) + list(extra_ignores or [])
    disabled_rules: set[str] = {str(r).lower() for r in (cfg.get("disable_rules") or [])}
    report = AuditReport(repo_name=root.name)

    security_score = 100
    maint_score = 100
    tests_ci_score = 0
    docs_score = 0

    all_rel_paths: set[str] = set()
    all_hotspots: list[ComplexityHotspot] = []

    has_readme = False
    has_license = False
    has_contributing = False
    has_issue_template = False
    has_pr_template = False
    has_security_policy = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if ignore_patterns and is_ignored(rel, ignore_patterns):
                continue

            all_rel_paths.add(rel)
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
            elif low_rel in ("security.md", ".github/security.md"):
                has_security_policy = True

            if is_binary_artifact(rel):
                security_score -= 10
                report.findings.append(
                    Finding("MEDIUM", "Security", rel, "Compiled binary artifact tracked in repository (OpenSSF Binary-Artifacts).")
                )

            if low_rel.startswith(".github/workflows/") and low_rel.endswith((".yml", ".yaml")):
                report.workflow_files += 1
                wf_text = fpath.read_text(encoding="utf-8", errors="ignore")
                for wf in audit_workflow_file(rel, wf_text):
                    security_score -= wf.penalty
                    report.findings.append(Finding(wf.severity, "Security", wf.file, wf.message, line=wf.line))

            size_kb = fpath.stat().st_size // 1024
            if size_kb > 500 and not low_rel.endswith((".pdf", ".png", ".jpg", ".gif", ".docx", ".ttf", ".otf", ".woff", ".woff2", ".svg", ".ico")):
                maint_score -= 10
                report.findings.append(
                    Finding("MEDIUM", "Maintainability", rel, f"Large file ({size_kb} KB) tracked in repository.")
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

            if rel.endswith(("scanner.py", "pr_review.py")) or is_test_file(rel) or ext == ".md":
                continue

            # AST / Complexity analysis
            if ext == ".py":
                comp = analyze_python_ast(rel, text)
                all_hotspots.extend(comp.hotspots)
                for sfile, sline in comp.silent_excepts:
                    maint_score -= 5
                    report.findings.append(
                        Finding("MEDIUM", "Maintainability", sfile, "Silent `except: pass` swallows errors.", line=sline)
                    )
            elif ext in (".ts", ".tsx", ".js", ".jsx"):
                comp = analyze_ts_js(rel, text)
                all_hotspots.extend(comp.hotspots)
                if comp.any_type_count >= 5:
                    maint_score -= 4
                    report.findings.append(
                        Finding("LOW", "Maintainability", rel, f"High TypeScript `any` usage ({comp.any_type_count} occurrences).")
                    )

            # Line-by-line security & hygiene scan
            for lineno, line_text in enumerate(lines, 1):
                if "re.compile(" in line_text or "repopulse-ignore" in line_text:
                    continue
                if "secrets" not in disabled_rules:
                    for label, pat in SECRET_PATTERNS:
                        if pat.search(line_text):
                            security_score -= 35
                            report.findings.append(
                                Finding("HIGH", "Security", rel, f"Potential hardcoded {label} detected.", line=lineno)
                            )
                    m_sec = ASSIGN_SECRET_RE.search(line_text)
                    if m_sec and shannon_entropy(m_sec.group(1)) >= 3.3 and "example" not in line_text.lower():
                        security_score -= 25
                        report.findings.append(
                            Finding("HIGH", "Security", rel, "High-entropy hardcoded credential assignment.", line=lineno)
                        )

                if "unsafe" not in disabled_rules:
                    for label, pat in UNSAFE_PATTERNS:
                        if pat.search(line_text):
                            security_score -= 10
                            report.findings.append(
                                Finding("MEDIUM", "Security", rel, f"Unsafe pattern `{label}` found.", line=lineno)
                            )

                if ext in (".ts", ".tsx", ".js", ".jsx") and DEBUG_PATTERN.search(line_text):
                    maint_score -= 3
                    report.findings.append(
                        Finding("LOW", "Maintainability", rel, "Debug statement (`console.log`/`debugger`) present.", line=lineno)
                    )

            todo_count = len(TODO_PATTERN.findall(text))
            if todo_count >= 3:
                maint_score -= 4
                report.findings.append(
                    Finding("LOW", "Maintainability", rel, f"Contains {todo_count} `TODO/FIXME` markers.")
                )

    # Top complexity hotspots
    high_hotspots = [h for h in all_hotspots if h.cyclomatic >= 15]
    for h in high_hotspots[:5]:
        maint_score -= 5
        report.findings.append(
            Finding(
                "MEDIUM",
                "Maintainability",
                h.file,
                f"High cyclomatic complexity ({h.cyclomatic}) in `{h.symbol}()` ({h.loc} LOC).",
                line=h.line,
            )
        )
    report.complexity_hotspots = sorted(all_hotspots, key=lambda x: (-x.cyclomatic, -x.loc))[:8]

    # Dependency & supply-chain audit
    deps = audit_dependencies(root, all_rel_paths)
    report.dependencies = deps
    if not deps.env_protected:
        security_score -= 25
        report.findings.append(Finding("HIGH", "Security", ".env", "`.env` file is present without `.gitignore` protection."))
    for pfile, dep in deps.unpinned_deps[:5]:
        report.findings.append(Finding("LOW", "Dependencies", pfile, f"Unpinned dependency `{dep}`."))
    if deps.total_deps > 0 and not deps.has_lockfile:
        report.findings.append(Finding("MEDIUM", "Dependencies", "lockfile", "No lockfile (`package-lock.json`/`poetry.lock`/`uv.lock`) found."))

    if has_security_policy:
        security_score = min(100, security_score + 0)
    elif report.total_files > 0:
        report.findings.append(Finding("LOW", "Docs & Community", "SECURITY.md", "Add `SECURITY.md` vulnerability disclosure policy (OpenSSF Security-Policy)."))

    # Git history & bus factor
    report.git_telemetry = analyze_git_history(root)

    # Docs & Community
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
        report.findings.append(Finding("LOW", "Docs & Community", "CONTRIBUTING.md", "Add `CONTRIBUTING.md`."))
    if has_issue_template:
        docs_score += 15
    else:
        report.findings.append(Finding("LOW", "Docs & Community", ".github/ISSUE_TEMPLATE/", "Add Issue templates."))
    if has_pr_template:
        docs_score += 10
    else:
        report.findings.append(Finding("LOW", "Docs & Community", ".github/PULL_REQUEST_TEMPLATE.md", "Add PR template."))

    # Tests & CI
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
    maint_score = max(0, min(100, maint_score))
    tests_ci_score = max(0, min(100, tests_ci_score))
    docs_score = max(0, min(100, docs_score))

    report.pillar_scores = {
        "Security": security_score,
        "Maintainability": maint_score,
        "Tests & CI": tests_ci_score,
        "Dependencies": deps.score,
        "Docs & Community": docs_score,
    }
    overall = round(
        security_score * 0.30
        + maint_score * 0.20
        + tests_ci_score * 0.20
        + deps.score * 0.15
        + docs_score * 0.15
    )
    sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    min_rank = sev_rank.get(min_severity.upper(), 1)
    if min_rank > 1:
        report.findings = [f for f in report.findings if sev_rank.get(f.severity, 1) >= min_rank]

    report.overall_score = overall
    report.grade = compute_grade(overall)
    return report
