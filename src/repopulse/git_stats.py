"""Git history, bus-factor, commit velocity, and code-churn analyzer."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

CONVENTIONAL_RE = re.compile(r"^(?:feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(?:\([^)]+\))?!?: ")


@dataclass
class GitTelemetry:
    is_git_repo: bool = False
    commits_90d: int = 0
    bus_factor: int = 0
    top_contributors: list[tuple[str, int]] = field(default_factory=list)
    churn_hotspots: list[tuple[str, int]] = field(default_factory=list)
    conventional_pct: float = 0.0


def analyze_git_history(root: Path) -> GitTelemetry:
    telemetry = GitTelemetry()
    if not (root / ".git").exists():
        return telemetry

    telemetry.is_git_repo = True
    proc = subprocess.run(
        ["git", "log", "--since=90 days ago", "--pretty=format:%an\t%s"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return telemetry

    authors: dict[str, int] = {}
    conv_hits = 0
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    telemetry.commits_90d = len(lines)

    for ln in lines:
        parts = ln.split("\t", 1)
        author = parts[0].strip()
        subj = parts[1].strip() if len(parts) > 1 else ""
        authors[author] = authors.get(author, 0) + 1
        if CONVENTIONAL_RE.match(subj):
            conv_hits += 1

    sorted_authors = sorted(authors.items(), key=lambda x: -x[1])
    telemetry.top_contributors = sorted_authors[:5]
    telemetry.conventional_pct = round((conv_hits / max(1, telemetry.commits_90d)) * 100, 1)

    # Bus factor: minimum contributors accounting for >= 50% of commits
    acc = 0
    bf = 0
    half = telemetry.commits_90d * 0.5
    for _, cnt in sorted_authors:
        acc += cnt
        bf += 1
        if acc >= half:
            break
    telemetry.bus_factor = bf

    # Code churn: most frequently modified files in last 90 days
    churn_proc = subprocess.run(
        ["git", "log", "--since=90 days ago", "--name-only", "--pretty=format:"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if churn_proc.returncode == 0:
        file_counts: dict[str, int] = {}
        for f in churn_proc.stdout.splitlines():
            clean = f.strip()
            if clean:
                file_counts[clean] = file_counts.get(clean, 0) + 1
        telemetry.churn_hotspots = sorted(file_counts.items(), key=lambda x: -x[1])[:5]

    return telemetry
