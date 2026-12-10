"""Reporters for RepoPulse: Markdown, JSON, SARIF 2.1.0, SVG Badge, and Interactive HTML Dashboard."""

from __future__ import annotations

import html
import json
import os
from dataclasses import asdict
from pathlib import Path

from .scanner import AuditReport


def grade_color(score: int) -> str:
    if score >= 90:
        return "#22C55E"
    if score >= 80:
        return "#38BDF8"
    if score >= 70:
        return "#F59E0B"
    return "#EF4444"


def render_markdown(report: AuditReport) -> str:
    pillars = "\n".join(f"| **{name}** | **{score}/100** |" for name, score in report.pillar_scores.items())
    hotspots = (
        "\n".join(
            f"| `{h.file}:{h.line}` | `{h.symbol}()` | **{h.cyclomatic}** | {h.loc} |"
            for h in report.complexity_hotspots[:5]
        )
        if report.complexity_hotspots
        else "| — | — | — | — |"
    )
    findings_lines = (
        "\n".join(
            f"- **[{f.severity}]** `{f.category}` (`{f.file}:{f.line}`): {f.message}"
            for f in report.findings[:25]
        )
        if report.findings
        else "- ✅ Zero issues detected! Repository is in top shape."
    )
    langs = ", ".join(f"`{k}` ({v})" for k, v in sorted(report.languages.items(), key=lambda x: -x[1])) or "None"
    git_line = (
        f"• **90d Commits:** `{report.git_telemetry.commits_90d}` • **Bus Factor:** `{report.git_telemetry.bus_factor}` • **Conventional Commits:** `{report.git_telemetry.conventional_pct}%`"
        if report.git_telemetry.is_git_repo
        else ""
    )

    return "\n".join(
        [
            f"# 🩺 RepoPulse Audit Report — `{report.repo_name}`",
            "",
            f"**Overall Health Score:** **{report.overall_score}/100** (Grade **{report.grade}**)",
            f"**Files:** `{report.total_files}` • **LOC:** `{report.total_loc}` • **Tests:** `{report.test_files}` • **Workflows:** `{report.workflow_files}` {git_line}",
            f"**Languages:** {langs}",
            "",
            "## 5-Pillar Breakdown",
            "| Pillar | Score |",
            "| :--- | :---: |",
            pillars,
            "",
            "## Top Complexity Hotspots",
            "| Location | Function | Cyclomatic | LOC |",
            "| :--- | :--- | :---: | :---: |",
            hotspots,
            "",
            "## Findings",
            findings_lines,
            "",
        ]
    )


def render_json(report: AuditReport) -> str:
    return json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n"


def render_sarif(report: AuditReport) -> str:
    """Render findings as SARIF 2.1.0 for GitHub Code Scanning integration."""
    level_map = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f"repopulse/{f.category.lower().replace(' & ', '-').replace(' ', '-')}",
                "level": level_map.get(f.severity, "note"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RepoPulse",
                        "informationUri": "https://github.com/AM-mirzanejad/RepoPulse",
                        "version": "1.1.0",
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as fp:
            fp.write(markdown + "\n")


def render_badge_svg(report: AuditReport) -> str:
    color = grade_color(report.overall_score)
    label = "RepoPulse"
    value = f"{report.grade} ({report.overall_score}/100)"
    lw, vw = 76, 92
    total_w = lw + vw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" role="img" aria-label="{label}: {value}">'
        f'<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{total_w}" height="22" rx="4" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="22" fill="#0F294A"/>'
        f'<rect x="{lw}" width="{vw}" height="22" fill="{color}"/>'
        f'<rect width="{total_w}" height="22" fill="url(#s)"/>'
        f'</g>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">'
        f'<text x="{lw / 2}" y="15">{label}</text>'
        f'<text x="{lw + vw / 2}" y="15" fill="#081428">{html.escape(value)}</text>'
        f'</g></svg>'
    )


def render_html(report: AuditReport) -> str:
    color = grade_color(report.overall_score)
    circ = 2 * 3.14159 * 52
    dash = (report.overall_score / 100) * circ

    pillar_cards = "\n".join(
        f'''<div class="pillar">
          <div class="p-head"><span>{html.escape(name)}</span><b>{score}/100</b></div>
          <div class="bar"><div class="fill" style="width:{score}%;background:{grade_color(score)}"></div></div>
        </div>'''
        for name, score in report.pillar_scores.items()
    )

    hotspot_rows = "\n".join(
        f'<tr><td><code>{html.escape(h.file)}:{h.line}</code></td><td><code>{html.escape(h.symbol)}()</code></td><td><b>{h.cyclomatic}</b></td><td>{h.loc}</td></tr>'
        for h in report.complexity_hotspots[:8]
    ) or '<tr><td colspan="4" style="text-align:center;color:#94A3B8;">No function complexity hotspots recorded.</td></tr>'

    finding_rows = "\n".join(
        f'<tr><td><span class="sev {f.severity.lower()}">{f.severity}</span></td><td>{html.escape(f.category)}</td><td><code>{html.escape(f.file)}:{f.line}</code></td><td>{html.escape(f.message)}</td></tr>'
        for f in report.findings
    ) or '<tr><td colspan="4" style="text-align:center;color:#34d399;">✅ Zero issues found!</td></tr>'

    return f'''<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RepoPulse Report — {html.escape(report.repo_name)}</title>
  <style>
    body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:#050D1A; color:#F8FAFC; }}
    .wrap {{ max-width:1060px; margin:0 auto; padding:32px 20px; }}
    .hero {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:24px; background:linear-gradient(135deg,#081428,#0F294A); border:1px solid #1E3A8A; border-radius:20px; padding:28px; }}
    .meta {{ color:#94A3B8; font-size:0.95rem; margin-top:6px; }}
    .pillars {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin:22px 0; }}
    .pillar {{ background:#0B1C36; border:1px solid #1E3A8A; border-radius:14px; padding:16px; }}
    .p-head {{ display:flex; justify-content:space-between; margin-bottom:10px; font-size:0.9rem; }}
    .bar {{ height:8px; border-radius:999px; background:#1E293B; overflow:hidden; }}
    .fill {{ height:100%; border-radius:999px; }}
    h2 {{ margin:26px 0 12px; font-size:1.15rem; }}
    table {{ width:100%; border-collapse:collapse; background:#0B1C36; border:1px solid #1E3A8A; border-radius:14px; overflow:hidden; }}
    th, td {{ padding:11px 14px; border-bottom:1px solid #1E3A8A; text-align:left; font-size:0.86rem; }}
    th {{ background:#0F294A; color:#94A3B8; font-size:0.75rem; text-transform:uppercase; }}
    .sev {{ padding:3px 8px; border-radius:999px; font-size:0.74rem; font-weight:700; }}
    .sev.high {{ background:rgba(239,68,68,.2); color:#F87171; }}
    .sev.medium {{ background:rgba(245,158,11,.2); color:#FBBF24; }}
    .sev.low {{ background:rgba(56,189,248,.2); color:#38BDF8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div>
        <h1 style="margin:0;">🩺 RepoPulse — {html.escape(report.repo_name)}</h1>
        <p class="meta">{report.total_files} files • {report.total_loc} LOC • {report.test_files} tests • {report.workflow_files} CI workflows • Bus Factor: {report.git_telemetry.bus_factor}</p>
      </div>
      <svg width="130" height="130" viewBox="0 0 130 130">
        <circle cx="65" cy="65" r="52" stroke="#1E293B" stroke-width="10" fill="none"/>
        <circle cx="65" cy="65" r="52" stroke="{color}" stroke-width="10" fill="none" stroke-dasharray="{dash:.1f} {circ:.1f}" stroke-linecap="round" transform="rotate(-90 65 65)"/>
        <text x="65" y="62" text-anchor="middle" fill="#F8FAFC" font-size="26" font-weight="800">{report.grade}</text>
        <text x="65" y="84" text-anchor="middle" fill="#94A3B8" font-size="13">{report.overall_score}/100</text>
      </svg>
    </div>
    <div class="pillars">{pillar_cards}</div>
    <h2>🔥 Top Complexity Hotspots</h2>
    <table>
      <thead><tr><th>Location</th><th>Function</th><th>Cyclomatic</th><th>LOC</th></tr></thead>
      <tbody>{hotspot_rows}</tbody>
    </table>
    <h2>📋 Findings</h2>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
      <input id="fSearch" type="search" placeholder="Filter findings by file or message..." style="flex:1 1 220px;background:#0B1C36;border:1px solid #1E3A8A;color:#F8FAFC;padding:8px 12px;border-radius:8px;outline:none;" />
      <button class="fBtn" data-sev="ALL" style="background:#0EA5E9;color:#04101E;border:none;padding:8px 12px;border-radius:8px;font-weight:700;cursor:pointer;">All</button>
      <button class="fBtn" data-sev="HIGH" style="background:#0B1C36;color:#F87171;border:1px solid #1E3A8A;padding:8px 12px;border-radius:8px;font-weight:700;cursor:pointer;">HIGH</button>
      <button class="fBtn" data-sev="MEDIUM" style="background:#0B1C36;color:#FBBF24;border:1px solid #1E3A8A;padding:8px 12px;border-radius:8px;font-weight:700;cursor:pointer;">MEDIUM</button>
      <button class="fBtn" data-sev="LOW" style="background:#0B1C36;color:#38BDF8;border:1px solid #1E3A8A;padding:8px 12px;border-radius:8px;font-weight:700;cursor:pointer;">LOW</button>
    </div>
    <table id="fTable">
      <thead><tr><th>Severity</th><th>Category</th><th>Location</th><th>Details</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </div>
  <script>
    (function() {{
      let activeSev = 'ALL';
      const searchEl = document.getElementById('fSearch');
      const rows = Array.from(document.querySelectorAll('#fTable tbody tr'));
      function applyFilters() {{
        const q = (searchEl.value || '').toLowerCase();
        rows.forEach((tr) => {{
          const sevEl = tr.querySelector('.sev');
          if (!sevEl) return;
          const sev = sevEl.textContent.trim();
          const okSev = activeSev === 'ALL' || sev === activeSev;
          const okText = !q || tr.textContent.toLowerCase().includes(q);
          tr.style.display = (okSev && okText) ? '' : 'none';
        }});
      }}
      searchEl.addEventListener('input', applyFilters);
      document.querySelectorAll('.fBtn').forEach((btn) => {{
        btn.addEventListener('click', () => {{
          activeSev = btn.dataset.sev;
          applyFilters();
        }});
      }});
    }})();
  </script>
</body>
</html>'''
