"""OpenSSF Scorecard & Repolinter-inspired CI/CD workflow and binary-artifact checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

BINARY_ARTIFACT_EXTS = {".exe", ".dll", ".so", ".dylib", ".jar", ".pyc", ".pyo", ".whl"}

SCRIPT_INJECTION_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_ref)\s*\}\}"
)
UNPINNED_ACTION_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(main|master|HEAD)\b")


@dataclass
class WorkflowFinding:
    severity: str
    file: str
    line: int
    message: str
    penalty: int


def audit_workflow_file(rel_path: str, text: str) -> list[WorkflowFinding]:
    findings: list[WorkflowFinding] = []
    lines = text.splitlines()

    has_permissions = any(re.match(r"^\s*permissions\s*:", ln) for ln in lines)
    if not has_permissions:
        findings.append(
            WorkflowFinding(
                "MEDIUM",
                rel_path,
                1,
                "Workflow lacks explicit `permissions:` block (OpenSSF Token-Permissions).",
                8,
            )
        )

    if "pull_request_target" in text and "github.event.pull_request.head" in text:
        findings.append(
            WorkflowFinding(
                "HIGH",
                rel_path,
                1,
                "Dangerous `pull_request_target` with PR head checkout (Pwn-Request risk).",
                25,
            )
        )

    for lineno, line in enumerate(lines, 1):
        if "repopulse-ignore" in line:
            continue
        if "write-all" in line:
            findings.append(
                WorkflowFinding("HIGH", rel_path, lineno, "Overly broad `write-all` token permission.", 20)
            )
        if SCRIPT_INJECTION_RE.search(line):
            findings.append(
                WorkflowFinding(
                    "HIGH",
                    rel_path,
                    lineno,
                    "Untrusted GitHub event context interpolated directly in workflow (Script Injection risk).",
                    20,
                )
            )
        m_act = UNPINNED_ACTION_RE.search(line)
        if m_act:
            findings.append(
                WorkflowFinding(
                    "LOW",
                    rel_path,
                    lineno,
                    f"Action `{m_act.group(1)}@{m_act.group(2)}` tracks mutable branch instead of tag/SHA.",
                    4,
                )
            )

    return findings


def is_binary_artifact(rel_path: str) -> bool:
    return Path(rel_path).suffix.lower() in BINARY_ARTIFACT_EXTS
