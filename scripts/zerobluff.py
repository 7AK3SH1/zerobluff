#!/usr/bin/env python3
"""ZeroBluff CLI -- Offline AI-Code Lie Detector & Pre-Merge Trust Gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from scripts import __version__
from scripts.analyzers import run_all_analyzers
from scripts.diff_parser import (
    collect_git_diff,
    current_git_branch,
    detect_git_root,
    parse_unified_diff,
    scan_directory_as_diff,
)
from scripts.hooks import (
    build_claude_hook_snippet,
    build_ci_workflow_snippet,
    install_git_precommit_hook,
)
from scripts.html_studio import render_html_studio
from scripts.manifest_index import build_project_manifest
from scripts.models import AuditConfig, AuditReport
from scripts.renderers import (
    render_pr_markdown,
    render_sarif,
    render_terminal_report,
    render_trust_card_svg,
)
from scripts.scorer import score_audit


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _parse_csv_tokens(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(tok.strip() for tok in raw.split(",") if tok.strip())


def _emit_artifacts(report: AuditReport, args: argparse.Namespace) -> dict[str, str]:
    written: dict[str, str] = {}
    if getattr(args, "html", None):
        out = Path(args.html)
        _write_text(out, render_html_studio(report))
        written["html"] = str(out)
    if getattr(args, "svg", None):
        out = Path(args.svg)
        theme = getattr(args, "svg_theme", "dark")
        _write_text(out, render_trust_card_svg(report, theme=theme))
        written["svg"] = str(out)
    if getattr(args, "pr_comment", None):
        out = Path(args.pr_comment)
        _write_text(out, render_pr_markdown(report))
        written["pr_comment"] = str(out)
    if getattr(args, "sarif", None):
        out = Path(args.sarif)
        _write_text(out, render_sarif(report))
        written["sarif"] = str(out)
    if getattr(args, "fix_prompt", None):
        out = Path(args.fix_prompt)
        _write_text(out, report.fix_prompt + "\n")
        written["fix_prompt"] = str(out)
    if getattr(args, "json_out", None):
        out = Path(args.json_out)
        _write_text(out, json.dumps(report.to_dict(), indent=2) + "\n")
        written["json"] = str(out)
    return written


def _exit_code_for_report(report: AuditReport, fail_on_block: bool, strict: bool) -> int:
    if not fail_on_block:
        return 0
    if report.summary.verdict == "BLOCKED":
        return 2
    if strict and report.summary.verdict == "SUSPECT":
        return 2
    return 0


def _print_result(report: AuditReport, written: dict[str, str], *, json_stdout: bool, no_color: bool) -> None:
    if json_stdout:
        payload = {
            "summary": report.summary.to_dict(),
            "findings": [f.to_dict() for f in report.findings],
            "suppressed_entries": report.suppressed_entries,
            "artifacts": written,
        }
        print(json.dumps(payload, indent=2))
    else:
        use_color = (not no_color) and sys.stdout.isatty()
        print(render_terminal_report(report, use_color=use_color))
        if written:
            print("Artifacts written:")
            for k, v in written.items():
                print(f"  - {k}: {v}")


def _cmd_check(args: argparse.Namespace) -> int:
    ignore_rules = _parse_csv_tokens(args.ignore_rules)
    exclude_globs = _parse_csv_tokens(args.exclude)
    warnings: list[str] = []

    if args.patch:
        patch_path = Path(args.patch)
        if not patch_path.is_file():
            raise FileNotFoundError(f"Patch file not found: {patch_path}")
        repo_root = Path(args.root).resolve() if args.root else patch_path.resolve().parent
        diff_text = patch_path.read_text(encoding="utf-8", errors="replace")
        diff_files = parse_unified_diff(diff_text, repo_root=repo_root if args.root else None, exclude_globs=exclude_globs)
        target_label = patch_path.name
        branch = ""
        mode = "patch"
    else:
        start_dir = Path(args.root).resolve() if args.root else Path.cwd().resolve()
        git_root = detect_git_root(start_dir)
        if git_root is None:
            raise ValueError(
                f"'{start_dir}' is not inside a git repository. Use --patch <file.diff> or 'zerobluff scan <dir>'."
            )
        repo_root = git_root
        diff_files, target_label, warnings = collect_git_diff(
            repo_root,
            staged=args.staged,
            base_ref=args.base or "",
            commit_range=args.range or "",
            include_untracked=not args.no_untracked,
            exclude_globs=exclude_globs,
        )
        branch = current_git_branch(repo_root)
        mode = "diff"

    manifest = build_project_manifest(repo_root)
    config = AuditConfig(
        repo_root=str(repo_root),
        target_label=args.label or target_label,
        branch_name=branch,
        base_ref=args.base or "",
        strict=args.strict,
        ignore_rules=ignore_rules,
        exclude_globs=exclude_globs,
    )
    findings, suppressed = run_all_analyzers(diff_files, manifest, config, mode=mode)
    report = score_audit(diff_files, findings, suppressed, config, mode=mode, warnings=warnings)
    written = _emit_artifacts(report, args)
    _print_result(report, written, json_stdout=args.json_stdout, no_color=args.no_color)
    return _exit_code_for_report(report, args.fail_on_block, args.strict)


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    ignore_rules = _parse_csv_tokens(args.ignore_rules)
    exclude_globs = _parse_csv_tokens(args.exclude)
    manifest_root = target if target.is_dir() else target.parent
    git_root = detect_git_root(manifest_root)
    effective_root = git_root or manifest_root
    manifest = build_project_manifest(effective_root)
    diff_files, warnings = scan_directory_as_diff(target, base_root=effective_root, exclude_globs=exclude_globs)

    config = AuditConfig(
        repo_root=str(git_root or manifest_root),
        target_label=args.label or target.name,
        branch_name=current_git_branch(git_root) if git_root else "",
        strict=args.strict,
        ignore_rules=ignore_rules,
        exclude_globs=exclude_globs,
    )
    findings, suppressed = run_all_analyzers(diff_files, manifest, config, mode="scan")
    report = score_audit(diff_files, findings, suppressed, config, mode="scan", warnings=warnings)
    written = _emit_artifacts(report, args)
    _print_result(report, written, json_stdout=args.json_stdout, no_color=args.no_color)
    return _exit_code_for_report(report, args.fail_on_block, args.strict)


def _cmd_install_hook(args: argparse.Namespace) -> int:
    script_path = Path(__file__).resolve()
    if args.claude:
        print(build_claude_hook_snippet(script_path))
        return 0
    if args.ci:
        print(build_ci_workflow_snippet())
        return 0
    start_dir = Path(args.root).resolve() if args.root else Path.cwd().resolve()
    git_root = detect_git_root(start_dir)
    if git_root is None:
        raise ValueError(f"No git repository found at {start_dir}.")
    hook_path = install_git_precommit_hook(git_root, script_path, force=args.force)
    print(f"Installed ZeroBluff pre-commit hook at: {hook_path}")
    return 0


def _add_output_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--label", default=None, help="Custom display label for the report header.")
    p.add_argument("--html", default=None, help="Write interactive offline HTML5 Diff Forensics Studio.")
    p.add_argument("--svg", default=None, help="Write standalone 960x360 PR Trust Card SVG.")
    p.add_argument("--svg-theme", choices=("dark", "light"), default="dark", help="Theme for SVG Trust Card.")
    p.add_argument("--pr-comment", default=None, help="Write GitHub Pull Request Markdown review comment.")
    p.add_argument("--sarif", default=None, help="Write SARIF 2.1.0 report for GitHub Code Scanning / IDEs.")
    p.add_argument("--fix-prompt", default=None, help="Write deterministic repair prompt for AI coding agents.")
    p.add_argument("--json", dest="json_out", default=None, help="Write full structured JSON audit report.")
    p.add_argument("--json-stdout", action="store_true", help="Print structured JSON summary to stdout instead of ASCII box.")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI color codes in terminal output.")
    p.add_argument("--ignore-rules", default="", help="Comma-separated rule IDs to skip (e.g. ZB013,ZB014).")
    p.add_argument("--exclude", default="", help="Comma-separated file globs to exclude (e.g. generated/*,*.min.js).")
    p.add_argument("--fail-on-block", action="store_true", help="Exit 2 when verdict is BLOCKED.")
    p.add_argument("--strict", action="store_true", help="With --fail-on-block, also exit 2 on SUSPECT verdict.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zerobluff",
        description="ZeroBluff -- Offline AI-Code Lie Detector & Pre-Merge Trust Gate.",
    )
    parser.add_argument("--version", action="version", version=f"zerobluff {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Audit a git diff (working tree, staged, PR base, range) or .diff patch.")
    p_check.add_argument("--root", default=None, help="Repository root directory (defaults to current directory).")
    p_check.add_argument("--staged", action="store_true", help="Audit staged changes only (ideal for pre-commit).")
    p_check.add_argument("--base", default=None, help="Compare current branch against base ref (e.g. main or origin/main).")
    p_check.add_argument("--range", default=None, help="Explicit git diff commit range (e.g. HEAD~3..HEAD).")
    p_check.add_argument("--patch", default=None, help="Audit a standalone unified .diff / .patch file offline.")
    p_check.add_argument("--no-untracked", action="store_true", help="Skip untracked new files in working-tree mode.")
    _add_output_flags(p_check)
    p_check.set_defaults(func=_cmd_check)

    p_scan = sub.add_parser("scan", help="Scan a directory or file directly without requiring git.")
    p_scan.add_argument("path", nargs="?", default=".", help="Directory or source file to audit (default: .).")
    _add_output_flags(p_scan)
    p_scan.set_defaults(func=_cmd_scan)

    p_hook = sub.add_parser("install-hook", help="Install a git pre-commit hook or print Claude Code / CI gate config.")
    p_hook.add_argument("--root", default=None, help="Repository root for --git hook installation.")
    p_hook.add_argument("--git", action="store_true", default=True, help="Install .git/hooks/pre-commit (default).")
    p_hook.add_argument("--claude", action="store_true", help="Print Claude Code Stop hook JSON snippet.")
    p_hook.add_argument("--ci", action="store_true", help="Print GitHub Actions PR Trust Gate YAML snippet.")
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing non-ZeroBluff git pre-commit hook.")
    p_hook.set_defaults(func=_cmd_install_hook)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, FileExistsError, PermissionError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
