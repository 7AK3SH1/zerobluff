"""Git pre-commit hook installer and AI agent / CI gate snippet generators for ZeroBluff."""

from __future__ import annotations

import json
from pathlib import Path
import stat


def build_git_precommit_script(zerobluff_script: Path) -> str:
    script_posix = zerobluff_script.resolve().as_posix()
    return f"""#!/usr/bin/env sh
# ZeroBluff pre-commit trust gate (auto-generated)
set -e
if command -v python3 >/dev/null 2>&1; then
  PY=python3
else
  PY=python
fi
"$PY" "{script_posix}" check --staged --fail-on-block
"""


def install_git_precommit_hook(repo_root: Path, zerobluff_script: Path, *, force: bool = False) -> Path:
    hooks_dir = repo_root / ".git" / "hooks"
    if not hooks_dir.is_dir():
        raise FileNotFoundError(f"No .git/hooks directory found under {repo_root}")
    hook_path = hooks_dir / "pre-commit"
    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if "ZeroBluff pre-commit trust gate" not in existing:
            raise FileExistsError(
                f"Existing pre-commit hook found at {hook_path}. Pass --force to replace it or append manually."
            )
    hook_path.write_text(build_git_precommit_script(zerobluff_script), encoding="utf-8", newline="\n")
    try:
        mode = hook_path.stat().st_mode
        hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    return hook_path


def build_claude_hook_snippet(zerobluff_script: Path) -> str:
    """Return a ready-to-paste Claude Code Stop hook JSON block for .claude/settings.json."""
    script_posix = zerobluff_script.resolve().as_posix()
    cfg = {
        "hooks": {
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": f'python3 "{script_posix}" check --fail-on-block',
                        }
                    ]
                }
            ]
        }
    }
    return json.dumps(cfg, indent=2) + "\n"


def build_ci_workflow_snippet() -> str:
    """Return a ready-to-drop GitHub Actions PR Trust Gate workflow template."""
    return """name: ZeroBluff PR Trust Gate

on:
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  zerobluff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Run ZeroBluff Pre-Merge Trust Gate
        run: |
          python scripts/zerobluff.py check \\
            --base origin/${{ github.base_ref }} \\
            --pr-comment zerobluff_pr.md \\
            --sarif zerobluff.sarif \\
            --svg zerobluff_card.svg \\
            --html zerobluff_studio.html \\
            --fail-on-block
"""
