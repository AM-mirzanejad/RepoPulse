"""Comprehensive unit tests for RepoPulse AST complexity, dependencies, git telemetry, PR reviewer, and reporters."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from repopulse.cli import main as cli_main  # noqa: E402
from repopulse.complexity import analyze_python_ast  # noqa: E402
from repopulse.deps import audit_dependencies  # noqa: E402
from repopulse.openssf import audit_workflow_file, is_binary_artifact  # noqa: E402
from repopulse.pr_review import COMMENT_MARKER, analyze_diff_text, render_pr_markdown, run_pr_review  # noqa: E402
from repopulse.reporters import render_badge_svg, render_html, render_json, render_markdown, render_sarif  # noqa: E402
from repopulse.scanner import scan_repository  # noqa: E402


class TestRepoPulse(unittest.TestCase):
    def test_scan_healthy_repo_gets_high_grade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n__pycache__/\n", encoding="utf-8")
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Security", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("# Contribute", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\npermissions:\n  contents: read\n", encoding="utf-8")
            (root / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
            (root / ".github" / "ISSUE_TEMPLATE" / "bug.yml").write_text("name: Bug\n", encoding="utf-8")
            (root / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text("## PR\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text("def test_add():\n    assert True\n", encoding="utf-8")

            report = scan_repository(root)
            self.assertEqual(report.overall_score, 100)
            self.assertEqual(report.grade, "A+")
            self.assertEqual(report.findings, [])

    def test_scan_detects_secret_with_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('x = 1\nAPI_KEY = "AIzaSyD-12345678901234567890123456789012345"\n', encoding="utf-8")
            report = scan_repository(root)
            self.assertLess(report.pillar_scores["Security"], 100)
            sec = [f for f in report.findings if f.severity == "HIGH" and f.category == "Security"]
            self.assertTrue(sec)
            self.assertEqual(sec[0].line, 2)

    def test_python_ast_complexity_and_silent_except(self) -> None:
        code = """def complex_fn(a, b, c, d):
    if a:
        for i in b:
            if i and c:
                while d:
                    try:
                        d -= 1
                    except Exception:
                        pass
    return a
"""
        res = analyze_python_ast("mod.py", code)
        self.assertEqual(len(res.hotspots), 1)
        self.assertGreaterEqual(res.hotspots[0].cyclomatic, 7)
        self.assertEqual(res.silent_excepts, [("mod.py", 8)])

    def test_dependency_audit_unpinned_and_env_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("SECRET=123", encoding="utf-8")
            (root / "requirements.txt").write_text("requests\nflask==3.0.0\n", encoding="utf-8")
            dep = audit_dependencies(root, {".env", "requirements.txt"})
            self.assertFalse(dep.env_protected)
            self.assertFalse(dep.has_lockfile)
            self.assertIn(("requirements.txt", "requests"), dep.unpinned_deps)

    def test_pr_diff_hunk_line_tracking_and_workflow_alert(self) -> None:
        diff = """diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1,0 +1,1 @@
+name: CI
diff --git a/src/main.ts b/src/main.ts
--- a/src/main.ts
+++ b/src/main.ts
@@ -9,0 +10,2 @@
+console.log("hello");
+// TODO: clean up
"""
        pr = analyze_diff_text(diff)
        self.assertEqual(pr.risk_level, "MEDIUM")
        self.assertTrue(any("CI workflow modified" in a for a in pr.alerts))
        self.assertTrue(any("`src/main.ts:10`" in f for f in pr.hygiene_findings))
        md = render_pr_markdown(pr, "main", "feat/demo")
        self.assertIn(COMMENT_MARKER, md)
        self.assertIn("Sensitive File Changes", md)

    def test_reporters_sarif_and_cli_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# App", encoding="utf-8")
            report = scan_repository(root)
            self.assertIn("RepoPulse", render_markdown(report))
            parsed = json.loads(render_json(report))
            self.assertEqual(parsed["repo_name"], root.name)
            self.assertIn("<svg", render_badge_svg(report))
            self.assertIn("<!doctype html>", render_html(report).lower())

            sarif = json.loads(render_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["runs"][0]["results"])

            out_html = root / "report.html"
            out_badge = root / "badge.svg"
            rc = cli_main(["audit", str(root), "--format", "html", "--output", str(out_html), "--badge", str(out_badge)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_html.is_file())
            self.assertTrue(out_badge.is_file())

    def test_inline_suppression_empty_repo_and_fail_under(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_report = scan_repository(root)
            self.assertEqual(empty_report.total_files, 0)
            self.assertLess(empty_report.overall_score, 70)

            rc_fail = cli_main(["audit", str(root), "--fail-under", "80"])
            self.assertEqual(rc_fail, 1)

            (root / "safe.py").write_text("x = eval('1+1')  # repopulse-ignore\n", encoding="utf-8")
            suppressed = scan_repository(root)
            self.assertFalse(any("eval()" in f.message for f in suppressed.findings))

            high_only = scan_repository(root, min_severity="HIGH")
            self.assertTrue(all(f.severity == "HIGH" for f in high_only.findings))

    def test_real_git_branch_pr_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=root, check=True, capture_output=True)
            (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "feat/risk"], cwd=root, check=True, capture_output=True)
            (root / "app.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "feat: run ls"], cwd=root, check=True, capture_output=True)

            md = run_pr_review("main", "HEAD", root)
            self.assertIn("os.system", md)
            self.assertIn("HIGH", md)

    def test_openssf_workflow_security_and_binary_artifacts(self) -> None:
        bad_wf = """name: Bad
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
"""
        findings = audit_workflow_file(".github/workflows/bad.yml", bad_wf)
        msgs = " ".join(f.message for f in findings)
        self.assertIn("Token-Permissions", msgs)
        self.assertIn("Pwn-Request", msgs)
        self.assertIn("Script Injection", msgs)
        self.assertIn("tracks mutable branch", msgs)
        self.assertTrue(is_binary_artifact("bin/tool.exe"))
        self.assertFalse(is_binary_artifact("src/app.py"))


if __name__ == "__main__":
    unittest.main()
