"""PR & Code Review Assistant — analyzes git diffs and posts sticky GitHub PR reviews."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .scanner import (
    DEBUG_PATTERN,
    SECRET_PATTERNS,
    TODO_PATTERN,
    UNSAFE_PATTERNS,
    is_test_file,
)

COMMENT_MARKER = "<!-- repopulse-pr-review -->"


@dataclass
class DiffReport:
    files_changed: list[str] = field(default_factory=list)
    added_lines: int = 0
    deleted_lines: int = 0
    modules: dict[str, int] = field(default_factory=dict)
    security_findings: list[str] = field(default_factory=list)
    hygiene_findings: list[str] = field(default_factory=list)
    large_files: list[tuple[str, int]] = field(default_factory=list)

    @property
    def size_label(self) -> str:
        total = self.added_lines + self.deleted_lines
        if total < 50:
            return "XS"
        if total < 200:
            return "S"
        if total < 500:
            return "M"
        if total < 1000:
            return "L"
        return "XL"

    @property
    def risk_level(self) -> str:
        if self.security_findings:
            return "HIGH"
        if self.size_label in ("L", "XL") or len(self.hygiene_findings) >= 4:
            return "MEDIUM"
        return "LOW"


def classify_module(path: str) -> str:
    low = path.lower()
    if low.startswith(".github/"):
        return "CI & Workflows"
    if is_test_file(low):
        return "Tests"
    if low.startswith(("docs/", "samples/")) or low.endswith(".md"):
        return "Docs"
    if low.startswith(("src/", "web/", "app/", "generator/")):
        return "Source"
    return "Config & Other"


def analyze_diff_text(diff_text: str, repo_root: Path | None = None) -> DiffReport:
    report = DiffReport()
    current_file = ""
    seen_files: set[str] = set()

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            if current_file and current_file not in seen_files:
                seen_files.add(current_file)
                report.files_changed.append(current_file)
                mod = classify_module(current_file)
                report.modules[mod] = report.modules.get(mod, 0) + 1
                if repo_root is not None:
                    fpath = repo_root / current_file
                    if fpath.is_file():
                        size_kb = fpath.stat().st_size // 1024
                        if size_kb > 500 and not current_file.endswith((".pdf", ".png", ".docx")):
                            report.large_files.append((current_file, size_kb))
            continue

        if line.startswith(("--- ", "@@", "diff --git")):
            continue

        if line.startswith("+"):
            content = line[1:]
            report.added_lines += 1

            if current_file.endswith(("scanner.py", "pr_review.py")) or is_test_file(current_file):
                continue

            for label, pat in SECRET_PATTERNS:
                if pat.search(content):
                    report.security_findings.append(f"Potential **{label}** in `{current_file}`")

            if current_file.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".mjs")):
                for label, pat in UNSAFE_PATTERNS:
                    if pat.search(content):
                        report.security_findings.append(f"**{label}** added in `{current_file}`")
                if current_file.endswith((".ts", ".tsx", ".js", ".jsx")) and DEBUG_PATTERN.search(content):
                    report.hygiene_findings.append(f"Debug statement (`console.log`/`debugger`) in `{current_file}`")

            if TODO_PATTERN.search(content):
                report.hygiene_findings.append(f"New `TODO/FIXME` marker in `{current_file}`")

        elif line.startswith("-"):
            report.deleted_lines += 1

    has_src = any(classify_module(f) == "Source" for f in report.files_changed)
    has_test = any(is_test_file(f) for f in report.files_changed)
    if has_src and not has_test:
        report.hygiene_findings.append("Source files modified without accompanying test updates.")

    if report.size_label == "XL":
        report.hygiene_findings.append(
            f"Large PR (`{report.added_lines + report.deleted_lines}` changed lines) — consider splitting."
        )

    return report


def render_pr_markdown(report: DiffReport, base_ref: str, head_ref: str) -> str:
    mod_summary = ", ".join(f"`{k}` ({v})" for k, v in sorted(report.modules.items())) or "None"
    sec_block = (
        "\n".join(f"- 🔴 {item}" for item in dict.fromkeys(report.security_findings))
        if report.security_findings
        else "- ✅ No hardcoded secrets or unsafe patterns detected."
    )
    hygiene_items = list(dict.fromkeys(report.hygiene_findings))
    for path, kb in report.large_files:
        hygiene_items.append(f"Large file added: `{path}` ({kb} KB)")
    hygiene_block = (
        "\n".join(f"- 🟡 {item}" for item in hygiene_items)
        if hygiene_items
        else "- ✅ Clean diff: no debug leftovers, TODOs, or oversized files."
    )

    return "\n".join(
        [
            COMMENT_MARKER,
            "## 🩺 RepoPulse PR & Code Review Assistant",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| **Diff Range** | `{base_ref}...{head_ref}` |",
            f"| **PR Size** | **{report.size_label}** (`+{report.added_lines}` / `-{report.deleted_lines}` across `{len(report.files_changed)}` files) |",
            f"| **Risk Level** | **{report.risk_level}** |",
            f"| **Affected Modules** | {mod_summary} |",
            "",
            "### 🔒 Security & Secret Scan",
            sec_block,
            "",
            "### 🧹 Code Hygiene & Test Coverage",
            hygiene_block,
            "",
            "### ✅ Reviewer Checklist",
            "- [ ] Changes match the linked issue / PR description",
            "- [ ] Automated tests and linters pass cleanly",
            "- [ ] No unintended side effects or sensitive data leaks",
            "",
        ]
    )


def post_sticky_pr_comment(markdown: str) -> None:
    token = os.environ.get("GITHUB_TOKEN", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not (token and event_path and repo and Path(event_path).is_file()):
        return

    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr_number = (event.get("pull_request") or {}).get("number")
    if not pr_number:
        return

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "repopulse-pr-review",
    }
    comments_url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
    req = urllib.request.Request(comments_url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        comments = json.loads(resp.read().decode("utf-8"))

    existing_id = next((c.get("id") for c in comments if COMMENT_MARKER in (c.get("body") or "")), None)
    body_bytes = json.dumps({"body": markdown}).encode("utf-8")
    if existing_id:
        req2 = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/issues/comments/{existing_id}",
            data=body_bytes,
            headers=headers,
            method="PATCH",
        )
    else:
        req2 = urllib.request.Request(comments_url, data=body_bytes, headers=headers, method="POST")

    with urllib.request.urlopen(req2, timeout=15):
        pass


def run_pr_review(base_ref: str, head_ref: str, repo_root: Path, post_comment: bool = False) -> str:
    proc = subprocess.run(
        ["git", "diff", "--unified=0", f"{base_ref}...{head_ref}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    diff_text = proc.stdout if proc.returncode == 0 else ""
    report = analyze_diff_text(diff_text, repo_root)
    md = render_pr_markdown(report, base_ref, head_ref)
    if post_comment:
        post_sticky_pr_comment(md)
    return md
