"""Dependency, lockfile, and .env/.gitignore supply-chain auditor."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DependencyReport:
    package_managers: list[str] = field(default_factory=list)
    total_deps: int = 0
    unpinned_deps: list[tuple[str, str]] = field(default_factory=list)
    has_lockfile: bool = False
    has_gitignore: bool = False
    env_protected: bool = True
    score: int = 100


LOCKFILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
}


def audit_dependencies(root: Path, rel_paths: set[str]) -> DependencyReport:
    report = DependencyReport()
    low_map = {p.lower(): p for p in rel_paths}

    report.has_lockfile = any(Path(p).name in LOCKFILES for p in rel_paths)
    report.has_gitignore = ".gitignore" in low_map

    if report.has_gitignore:
        gi_text = (root / low_map[".gitignore"]).read_text(encoding="utf-8", errors="ignore")
        if ".env" in low_map and ".env" not in gi_text:
            report.env_protected = False
            report.score -= 25
    elif ".env" in low_map:
        report.env_protected = False
        report.score -= 30

    # Check package.json
    pkg_paths = [p for p in rel_paths if Path(p).name == "package.json"]
    for p in pkg_paths:
        report.package_managers.append("npm/node")
        try:
            data = json.loads((root / p).read_text(encoding="utf-8"))
        except Exception:
            continue
        for sec in ("dependencies", "devDependencies"):
            deps = data.get(sec) or {}
            if isinstance(deps, dict):
                for name, ver in deps.items():
                    report.total_deps += 1
                    v = str(ver).strip()
                    if v in ("*", "latest", "") or v.startswith(">"):
                        report.unpinned_deps.append((p, f"{name}@{v or 'empty'}"))

    # Check requirements*.txt
    req_paths = [p for p in rel_paths if re.match(r"^requirements.*\.txt$", Path(p).name)]
    for p in req_paths:
        report.package_managers.append("pip")
        for line in (root / p).read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip()
            if not clean or clean.startswith(("#", "-")):
                continue
            report.total_deps += 1
            if not any(op in clean for op in ("==", ">=", "~=", "<=")):
                report.unpinned_deps.append((p, clean))

    # Check pyproject.toml
    if "pyproject.toml" in low_map:
        report.package_managers.append("pyproject")

    report.package_managers = list(dict.fromkeys(report.package_managers))

    if report.total_deps > 0 and not report.has_lockfile:
        report.score -= 15
    if report.unpinned_deps:
        report.score -= min(25, len(report.unpinned_deps) * 5)

    report.score = max(0, min(100, report.score))
    return report
