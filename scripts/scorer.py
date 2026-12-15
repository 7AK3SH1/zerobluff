"""4-pillar Trust Score engine, verdict gate, and AI Agent Repair Prompt builder."""

from __future__ import annotations

from collections import defaultdict

from .models import AuditConfig, AuditReport, AuditSummary, DiffFile, FileSummary, Finding

PILLAR_WEIGHTS: dict[str, float] = {
    "test_honesty": 0.35,
    "dependency_reality": 0.25,
    "error_type": 0.20,
    "authenticity_security": 0.20,
}


def build_fix_prompt(findings: list[Finding], target_label: str, inline_suppressions: int) -> str:
    """Build a surgical, zero-fluff repair prompt ready to paste directly back to any AI coding agent."""
    if not findings:
        return (
            f"ZeroBluff audit passed for '{target_label}' with 0 blocking findings"
            + (f" ({inline_suppressions} inline suppression(s) audited)." if inline_suppressions else ".")
        )

    lines = [
        f"ZeroBluff caught {len(findings)} trust issue(s) in '{target_label}'. Fix every item below WITHOUT adding ignore/skip directives or weakening tests:",
        "",
    ]
    for idx, f in enumerate(findings[:25], start=1):
        lines.append(
            f"{idx}. [{f.severity.upper()} {f.rule_id}] {f.file_path}:{f.line} -- {f.title}"
        )
        lines.append(f"   Evidence: {f.detail}")
        lines.append(f"   Required fix: {f.remediation}")
    if len(findings) > 25:
        lines.append(f"... plus {len(findings) - 25} additional finding(s). Re-run ZeroBluff after fixing the top blockers.")
    lines.extend(
        [
            "",
            "Verification gate after fixes:",
            "- Re-run the full test suite and confirm every assertion verifies real behavior.",
            "- Re-run `python scripts/zerobluff.py check --fail-on-block` until verdict is TRUSTED (exit 0).",
        ]
    )
    return "\n".join(lines)


def score_audit(
    diff_files: list[DiffFile],
    findings: list[Finding],
    suppressed: list[dict[str, object]],
    config: AuditConfig,
    *,
    mode: str = "diff",
    warnings: list[str] | None = None,
) -> AuditReport:
    """Aggregate findings into 4-pillar scores, file risk table, verdict, and repair prompt."""
    pillar_pen: dict[str, float] = {k: 0.0 for k in PILLAR_WEIGHTS}
    by_file: dict[str, list[Finding]] = defaultdict(list)

    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0

    for f in findings:
        # Cap repeat penalty per rule inside a single file to prevent one noisy file from skewing linearly while keeping criticals blocking
        pillar_pen[f.pillar] = min(100.0, pillar_pen.get(f.pillar, 0.0) + f.penalty)
        by_file[f.file_path].append(f)
        if f.severity == "critical":
            critical_count += 1
        elif f.severity == "high":
            high_count += 1
        elif f.severity == "medium":
            medium_count += 1
        else:
            low_count += 1

    test_score = max(0.0, round(100.0 - pillar_pen["test_honesty"], 1))
    dep_score = max(0.0, round(100.0 - pillar_pen["dependency_reality"], 1))
    err_score = max(0.0, round(100.0 - pillar_pen["error_type"], 1))
    sec_score = max(0.0, round(100.0 - pillar_pen["authenticity_security"], 1))

    trust_score = round(
        PILLAR_WEIGHTS["test_honesty"] * test_score
        + PILLAR_WEIGHTS["dependency_reality"] * dep_score
        + PILLAR_WEIGHTS["error_type"] * err_score
        + PILLAR_WEIGHTS["authenticity_security"] * sec_score,
        1,
    )

    # Hard critical gate: even a single critical bluff (test sabotage, hallucinated package, secret leak) blocks merge
    if critical_count > 0 or trust_score < 60.0:
        verdict = "BLOCKED"
        grade = "BLUFF_DETECTED"
    elif trust_score < 85.0 or high_count > 0:
        verdict = "SUSPECT"
        grade = "NEEDS_REVIEW"
    else:
        verdict = "TRUSTED"
        grade = "CLEAN"

    file_summaries: list[FileSummary] = []
    for df in diff_files:
        f_list = by_file.get(df.path, [])
        c_cnt = sum(1 for x in f_list if x.severity == "critical")
        h_cnt = sum(1 for x in f_list if x.severity == "high")
        risk = min(100.0, round(sum(x.penalty for x in f_list), 1))
        file_summaries.append(
            FileSummary(
                path=df.path,
                language=df.language,
                status=df.status,
                is_test=df.is_test,
                added_lines=df.added_lines,
                removed_lines=df.removed_lines,
                findings_count=len(f_list),
                critical_count=c_cnt,
                high_count=h_cnt,
                risk_score=risk,
            )
        )
    file_summaries.sort(key=lambda x: (-x.risk_score, -x.critical_count, -x.findings_count, x.path))

    test_cheats = sum(1 for f in findings if f.pillar == "test_honesty")
    phantom_imports = sum(1 for f in findings if f.pillar == "dependency_reality")
    err_bypasses = sum(1 for f in findings if f.rule_id in ("ZB009", "ZB010"))
    stubs_sec = sum(1 for f in findings if f.rule_id in ("ZB011", "ZB012", "ZB013", "ZB014", "ZB015", "ZB016"))

    summary = AuditSummary(
        target_label=config.target_label,
        branch_name=config.branch_name,
        base_ref=config.base_ref,
        mode=mode,
        files_analyzed=len(diff_files),
        test_files_analyzed=sum(1 for d in diff_files if d.is_test),
        lines_added=sum(d.added_lines for d in diff_files),
        lines_removed=sum(d.removed_lines for d in diff_files),
        total_findings=len(findings),
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        inline_suppressions=len(suppressed),
        test_cheats_count=test_cheats,
        phantom_imports_count=phantom_imports,
        error_type_bypasses_count=err_bypasses,
        stubs_security_count=stubs_sec,
        test_honesty_score=test_score,
        dependency_reality_score=dep_score,
        error_type_score=err_score,
        authenticity_security_score=sec_score,
        trust_score=trust_score,
        verdict=verdict,
        grade=grade,
    )

    fix_prompt = build_fix_prompt(findings, config.target_label, len(suppressed))
    return AuditReport(
        summary=summary,
        config=config,
        findings=findings,
        files=file_summaries,
        suppressed_entries=list(suppressed),
        fix_prompt=fix_prompt,
        warnings=list(warnings or []),
    )
