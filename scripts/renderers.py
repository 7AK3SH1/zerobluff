"""Terminal verdict box, GitHub PR Markdown comment, SARIF 2.1.0, and standalone 960x360 SVG Trust Card."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from . import __version__
from .models import AuditReport


def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _md_cell(value: str) -> str:
    return str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def _verdict_palette(verdict: str, dark: bool = True) -> tuple[str, str]:
    if verdict == "TRUSTED":
        return ("#2AC78E", "#12342A") if dark else ("#0D8458", "#E3F6EE")
    if verdict == "SUSPECT":
        return ("#F0A83C", "#362712") if dark else ("#B96B0A", "#FDF1DF")
    return ("#F25C6B", "#3A171C") if dark else ("#C62337", "#FDE6E9")


def render_terminal_report(report: AuditReport, *, use_color: bool = False) -> str:
    """Render a crisp, screenshot-ready terminal Trust Gate summary."""
    s = report.summary
    c_reset = "\033[0m" if use_color else ""
    c_bold = "\033[1m" if use_color else ""
    c_dim = "\033[2m" if use_color else ""
    if not use_color:
        c_v = ""
    elif s.verdict == "TRUSTED":
        c_v = "\033[32m"
    elif s.verdict == "SUSPECT":
        c_v = "\033[33m"
    else:
        c_v = "\033[31m"

    border = "=" * 78
    sub_rule = "-" * 78
    branch_txt = f" | branch: {s.branch_name}" if s.branch_name else ""
    lines = [
        border,
        f"{c_bold}ZEROBLUFF PRE-MERGE TRUST GATE v{__version__}{c_reset}  [{c_v}{c_bold}{s.verdict} / {s.grade}{c_reset}]",
        f"{c_dim}Target: {s.target_label}{branch_txt} | Files: {s.files_analyzed} ({s.test_files_analyzed} test) | +{s.lines_added} / -{s.lines_removed} lines{c_reset}",
        sub_rule,
        f"  Trust Score        : {c_v}{c_bold}{s.trust_score:5.1f} / 100{c_reset}",
        f"  Test Honesty (35%) : {s.test_honesty_score:5.1f}   |  Dependency Reality (25%) : {s.dependency_reality_score:5.1f}",
        f"  Error & Type (20%) : {s.error_type_score:5.1f}   |  Auth & Security    (20%) : {s.authenticity_security_score:5.1f}",
        sub_rule,
        (
            f"  Findings: {s.total_findings} total  "
            f"(critical={s.critical_count}, high={s.high_count}, medium={s.medium_count}, low={s.low_count})"
            + (f"  | Inline ignores: {s.inline_suppressions}" if s.inline_suppressions else "")
        ),
        (
            f"  Bluff Breakdown: {s.test_cheats_count} test cheats | {s.phantom_imports_count} phantom/broken imports | "
            f"{s.error_type_bypasses_count} silent catches/bypasses | {s.stubs_security_count} stubs/clones/security"
        ),
    ]

    if report.findings:
        lines.append(sub_rule)
        for f in report.findings[:15]:
            lines.append(f"  [{f.severity.upper():<8}] {f.rule_id}  {f.file_path}:{f.line}  -- {f.title}")
            lines.append(f"             {f.detail}")
        if len(report.findings) > 15:
            lines.append(f"  ... plus {len(report.findings) - 15} more finding(s). Inspect --html or --json for full ledger.")
    else:
        lines.append(sub_rule)
        lines.append("  Zero bluffs, test cheats, phantom imports, or security regressions detected.")

    lines.append(border)
    return "\n".join(lines)


def render_pr_markdown(report: AuditReport) -> str:
    """Render a drop-in GitHub Pull Request review comment in Markdown."""
    s = report.summary
    lines = [
        f"## ZeroBluff Pre-Merge Trust Gate: **{s.verdict}** (`{s.trust_score:.1f} / 100`)",
        "",
        f"- **Target**: `{_md_cell(s.target_label)}`"
        + (f" (`{_md_cell(s.branch_name)}`)" if s.branch_name else "")
        + f" | **Files**: `{s.files_analyzed}` (`{s.test_files_analyzed}` test) | **Diff**: `+{s.lines_added} / -{s.lines_removed}`",
        f"- **Findings**: `{s.total_findings}` (`{s.critical_count}` critical, `{s.high_count}` high, `{s.medium_count}` medium, `{s.low_count}` low)"
        + (f" | **Inline Suppressions Audited**: `{s.inline_suppressions}`" if s.inline_suppressions else ""),
        "",
        "| Trust Pillar | Weight | Score |",
        "| :--- | :---: | :---: |",
        f"| Test Honesty (`ZB001`--`ZB005`) | 35% | `{s.test_honesty_score:.1f} / 100` |",
        f"| Dependency & Path Reality (`ZB006`--`ZB008`) | 25% | `{s.dependency_reality_score:.1f} / 100` |",
        f"| Error & Type Integrity (`ZB009`--`ZB012`) | 20% | `{s.error_type_score:.1f} / 100` |",
        f"| Code Authenticity & Security (`ZB013`--`ZB016`) | 20% | `{s.authenticity_security_score:.1f} / 100` |",
        "",
    ]

    if not report.findings:
        lines.append("No test cheating, hallucinated dependencies, silent catches, stubs, or security regressions detected.")
    else:
        lines.extend(
            [
                "### Findings Ledger",
                "",
                "| Severity | Rule | Location | Diagnosis | Required Fix |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings[:30]:
            lines.append(
                f"| **{f.severity.upper()}** | `{f.rule_id}` | `{_md_cell(f.file_path)}:{f.line}` | "
                f"**{_md_cell(f.title)}**: {_md_cell(f.detail)} | {_md_cell(f.remediation)} |"
            )
        lines.extend(
            [
                "",
                "<details>",
                "<summary>Copyable Repair Prompt for Your AI Coding Agent</summary>",
                "",
                "```text",
                report.fix_prompt,
                "```",
                "",
                "</details>",
            ]
        )

    if report.suppressed_entries:
        lines.extend(["", "### Audited Inline Suppressions", ""])
        for item in report.suppressed_entries[:20]:
            lines.append(f"- `{item['rule_id']}` suppressed at `{item['file_path']}:{item['line']}`")

    return "\n".join(lines) + "\n"


def render_sarif(report: AuditReport) -> str:
    """Export findings as SARIF 2.1.0 JSON for GitHub Code Scanning and IDE Problems panels."""
    sev_to_level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title.replace(" ", ""),
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": sev_to_level.get(f.severity, "warning")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sev_to_level.get(f.severity, "warning"),
                "message": {"text": f"{f.detail} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ZeroBluff",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def render_trust_card_svg(report: AuditReport, *, theme: str = "dark") -> str:
    """Render a crisp 960x360 standalone SVG PR Trust Card for GitHub PRs, READMEs, and social sharing."""
    s = report.summary
    dark = theme != "light"
    accent, badge_bg = _verdict_palette(s.verdict, dark=dark)

    bg = "#0E131D" if dark else "#FFFFFF"
    header_bg = "#151C2B" if dark else "#121826"
    surface = "#161E2E" if dark else "#F4F6FA"
    border = "#27334B" if dark else "#DCE3EF"
    ink = "#EDF2FA" if dark else "#121826"
    muted = "#97A5BF" if dark else "#52607A"
    track = "#232E44" if dark else "#E5EBF5"

    cx, cy, r = 112, 182, 64
    circ = 2.0 * math.pi * r
    dash = circ * (max(0.0, min(100.0, s.trust_score)) / 100.0)

    def _p_color(v: float) -> str:
        if v >= 85.0:
            return "#2AC78E" if dark else "#0D8458"
        if v >= 60.0:
            return "#F0A83C" if dark else "#B96B0A"
        return "#F25C6B" if dark else "#C62337"

    pillars = [
        ("Test Honesty (35%)", s.test_honesty_score, 226, 98),
        ("Dependency Reality (25%)", s.dependency_reality_score, 588, 98),
        ("Error & Type Integrity (20%)", s.error_type_score, 226, 146),
        ("Auth & Security (20%)", s.authenticity_security_score, 588, 146),
    ]
    pillar_svg: list[str] = []
    for lbl, val, px, py in pillars:
        fw = max(0.0, min(334.0, (val / 100.0) * 334.0))
        pillar_svg.append(
            f'<text x="{px}" y="{py}" font-size="12" font-weight="600" fill="{muted}">{_esc(lbl)}</text>'
            f'<text x="{px + 334}" y="{py}" text-anchor="end" font-size="13" font-weight="700" fill="{ink}">{val:.1f}</text>'
            f'<rect x="{px}" y="{py + 8}" width="334" height="9" rx="4.5" fill="{track}"/>'
            f'<rect x="{px}" y="{py + 8}" width="{fw:.1f}" height="9" rx="4.5" fill="{_p_color(val)}"/>'
        )

    kpis = [
        ("Test Cheats", str(s.test_cheats_count), s.test_cheats_count > 0, 226),
        ("Phantom Imports", str(s.phantom_imports_count), s.phantom_imports_count > 0, 405),
        ("Silent Catches / Bypasses", str(s.error_type_bypasses_count), s.error_type_bypasses_count > 0, 584),
        ("Stubs / Clones / Sec", str(s.stubs_security_count), s.stubs_security_count > 0, 763),
    ]
    kpi_svg: list[str] = []
    for k_lbl, k_val, alert, kx in kpis:
        val_col = ("#F25C6B" if dark else "#C62337") if alert else ("#2AC78E" if dark else "#0D8458")
        kpi_svg.append(
            f'<rect x="{kx}" y="196" width="161" height="72" rx="7" fill="{surface}" stroke="{border}"/>'
            f'<text x="{kx + 12}" y="219" font-size="10.5" font-weight="600" fill="{muted}">{_esc(k_lbl)}</text>'
            f'<text x="{kx + 12}" y="252" font-size="24" font-weight="700" fill="{val_col}">{_esc(k_val)}</text>'
        )

    meta_str = f"Target: {s.target_label} | {s.files_analyzed} files (+{s.lines_added} / -{s.lines_removed})"
    if len(meta_str) > 68:
        meta_str = meta_str[:65] + "..."
    sup_note = f" | Inline ignores: {s.inline_suppressions}" if s.inline_suppressions else ""
    foot_right = f"Critical: {s.critical_count} | High: {s.high_count} | Medium: {s.medium_count} | Low: {s.low_count}{sup_note}"

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 360" width="960" height="360" role="img" aria-label="ZeroBluff Pre-Merge Trust Card">
  <style>
    text {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-variant-numeric: tabular-nums; }}
  </style>
  <rect x="0.5" y="0.5" width="959" height="359" rx="10" fill="{bg}" stroke="{border}"/>
  <rect x="0" y="0" width="960" height="64" rx="10" fill="{header_bg}"/>
  <rect x="0" y="52" width="960" height="12" fill="{header_bg}"/>
  <text x="28" y="29" font-size="17" font-weight="700" fill="#FFFFFF">ZeroBluff -- AI-Code Lie Detector &amp; Trust Gate</text>
  <text x="28" y="49" font-size="11.5" font-weight="500" fill="#9BA8C2">{_esc(meta_str)}</text>
  <rect x="752" y="16" width="180" height="32" rx="6" fill="{badge_bg}" stroke="{accent}" stroke-width="1.2"/>
  <text x="842" y="36.5" text-anchor="middle" font-size="12" font-weight="700" fill="{accent}">{_esc(s.verdict)} / {_esc(s.grade)}</text>

  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{track}" stroke-width="12"/>
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{accent}" stroke-width="12"
          stroke-dasharray="{dash:.2f} {circ:.2f}" stroke-linecap="round"
          transform="rotate(-90 {cx} {cy})"/>
  <text x="{cx}" y="{cy + 7}" text-anchor="middle" font-size="31" font-weight="700" fill="{ink}">{s.trust_score:.1f}</text>
  <text x="{cx}" y="{cy + 27}" text-anchor="middle" font-size="10.5" font-weight="600" fill="{muted}">TRUST SCORE</text>
  <text x="{cx}" y="284" text-anchor="middle" font-size="12" font-weight="600" fill="{ink}">{s.total_findings} finding(s)</text>
  <text x="{cx}" y="302" text-anchor="middle" font-size="11" font-weight="500" fill="{muted}">{s.test_files_analyzed} test file(s) audited</text>

  {''.join(pillar_svg)}
  {''.join(kpi_svg)}

  <line x1="28" y1="322" x2="932" y2="322" stroke="{border}" stroke-width="1"/>
  <text x="28" y="343" font-size="11" font-weight="500" fill="{muted}">Offline AST + Polyglot Diff Gate | Zero dependencies | Zero network calls</text>
  <text x="932" y="343" text-anchor="end" font-size="11" font-weight="600" fill="{ink}">{_esc(foot_right)}</text>
</svg>
"""
