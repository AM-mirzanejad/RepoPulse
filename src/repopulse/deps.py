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


def _check_env_protection(root: Path, low_map: dict[str, str], report: DependencyReport) -> None:
    report.has_gitignore = ".gitignore" in low_map
    if ".env" not in low_map:
        return
    if not report.has_gitignore:
        report.env_protected = False
        report.score -= 30
        return
    gi_text = (root / low_map[".gitignore"]).read_text(encoding="utf-8", errors="ignore")
    if ".env" not in gi_text:
        report.env_protected = False
        report.score -= 25


def _audit_package_json(root: Path, rel_path: str, report: DependencyReport) -> None:
    report.package_managers.append("npm/node")
    try:
        data = json.loads((root / rel_path).read_text(encoding="utf-8"))
    except Exception:
        return
    for sec in ("dependencies", "devDependencies"):
        deps = data.get(sec)
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            report.total_deps += 1
            v = str(ver).strip()
            if v in ("*", "latest", "") or v.startswith(">"):
                report.unpinned_deps.append((rel_path, f"{name}@{v or 'empty'}"))


def _audit_requirements_txt(root: Path, rel_path: str, report: DependencyReport) -> None:
    report.package_managers.append("pip")
    for line in (root / rel_path).read_text(encoding="utf-8", errors="ignore").splitlines():
        clean = line.strip()
        if not clean or clean.startswith(("#", "-")):
            continue
        report.total_deps += 1
        if not any(op in clean for op in ("==", ">=", "~=", "<=")):
            report.unpinned_deps.append((rel_path, clean))


def audit_dependencies(root: Path, rel_paths: set[str]) -> DependencyReport:
    report = DependencyReport()
    low_map = {p.lower(): p for p in rel_paths}
    report.has_lockfile = any(Path(p).name in LOCKFILES for p in rel_paths)
    _check_env_protection(root, low_map, report)

    for p in rel_paths:
        name = Path(p).name
        if name == "package.json":
            _audit_package_json(root, p, report)
        elif re.match(r"^requirements.*\.txt$", name):
            _audit_requirements_txt(root, p, report)

    if "pyproject.toml" in low_map:
        report.package_managers.append("pyproject")

    report.package_managers = list(dict.fromkeys(report.package_managers))
    if report.total_deps > 0 and not report.has_lockfile:
        report.score -= 15
    if report.unpinned_deps:
        report.score -= min(25, len(report.unpinned_deps) * 5)

    report.score = max(0, min(100, report.score))
    return report
