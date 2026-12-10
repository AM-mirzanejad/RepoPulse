"""Command-line interface for RepoPulse."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .pr_review import run_pr_review
from .reporters import (
    render_badge_svg,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    write_step_summary,
)
from .scanner import scan_repository


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="repopulse",
        description="RepoPulse — Repository Health, Security Auditor & PR Review Assistant",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # repopulse audit
    p_audit = sub.add_parser("audit", help="Audit repository health, security, tests, and docs")
    p_audit.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    p_audit.add_argument("--format", choices=["markdown", "json", "html", "sarif"], default="markdown")
    p_audit.add_argument("--output", type=str, default="", help="Write report to a file")
    p_audit.add_argument("--badge", type=str, default="", help="Write SVG health badge to path")
    p_audit.add_argument("--ignore", action="append", default=[], help="Glob pattern(s) to ignore")
    p_audit.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"], default="LOW", help="Minimum severity to include")
    p_audit.add_argument("--fail-under", type=int, default=0, help="Exit 1 if score is below threshold")

    # repopulse pr
    p_pr = sub.add_parser("pr", help="Analyze a git diff and generate a PR Review report")
    p_pr.add_argument("--base", default="main", help="Base git ref")
    p_pr.add_argument("--head", default="HEAD", help="Head git ref")
    p_pr.add_argument("--path", default=".", help="Repository path")
    p_pr.add_argument("--post-comment", action="store_true", help="Post sticky comment on GitHub PR")

    args = parser.parse_args(argv)

    if args.command == "audit":
        report = scan_repository(Path(args.path), extra_ignores=args.ignore, min_severity=args.min_severity)
        if args.format == "json":
            out = render_json(report)
        elif args.format == "html":
            out = render_html(report)
        elif args.format == "sarif":
            out = render_sarif(report)
        else:
            out = render_markdown(report)

        write_step_summary(render_markdown(report))

        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
        else:
            print(out)

        if args.badge:
            Path(args.badge).write_text(render_badge_svg(report), encoding="utf-8")

        if args.fail_under and report.overall_score < args.fail_under:
            print(f"RepoPulse score {report.overall_score} is below threshold {args.fail_under}", file=sys.stderr)
            return 1
        return 0

    if args.command == "pr":
        md = run_pr_review(args.base, args.head, Path(args.path), post_comment=args.post_comment)
        print(md)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
