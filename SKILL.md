---
name: zerobluff
description: >-
  Offline AI-code lie detector and pre-merge trust gate for Git diffs, pull requests, and
  repositories. Use before committing, opening a PR, or claiming a coding task is complete to
  deterministically catch deleted or weakened test assertions, tautological or assertion-free tests,
  skipped tests, self-mocking tests, coverage/CI gate sabotage, undeclared or hallucinated packages
  (slopsquatting), broken relative imports, silent exception swallowing, type/lint bypass spikes,
  unfinished stubs, AI chat residue, copy-paste clone bloat, hardcoded secrets, and security
  regressions across Python, TypeScript/JavaScript, Go, and Rust. Pure Python 3.9+ stdlib, zero
  pip installs, zero network calls.
version: "1.0.0"
license: Apache-2.0
---

# ZeroBluff -- Offline AI-Code Lie Detector & Pre-Merge Trust Gate

Never rely on self-reported "all tests pass, ready to merge" summaries without deterministic diff verification. ZeroBluff runs 100% locally using only the Python 3.9+ standard library (zero third-party packages, zero API keys, zero network calls) and exposes hidden AI-code shortcuts across **Python (AST), TypeScript/JavaScript, Go, and Rust**.

## Core Trust Rule (Read First)

Before declaring any non-trivial code edit, bug fix, or pull request complete, run ZeroBluff locally on the actual `git diff`. NEVER silence ZeroBluff findings by adding `# zerobluff: ignore`, `@ts-ignore`, `# type: ignore`, `@pytest.mark.skip`, or deleting assertions -- ZeroBluff explicitly audits and surfaces every inline suppression in the final Trust Receipt.

## Commands

| Goal | Command |
| :--- | :--- |
| Audit current working tree (staged + unstaged + untracked files) | `python scripts/zerobluff.py check --fail-on-block` |
| Audit staged changes only (pre-commit gate) | `python scripts/zerobluff.py check --staged --fail-on-block` |
| Audit full PR branch vs `main` with interactive HTML Studio, SVG Trust Card, PR Markdown, SARIF & Repair Prompt | `python scripts/zerobluff.py check --base main --html studio.html --svg trust_card.svg --pr-comment pr.md --sarif out.sarif --fix-prompt fix.md --fail-on-block` |
| Audit a standalone unified `.diff` / `.patch` file offline | `python scripts/zerobluff.py check --patch pr.diff --root . --html studio.html` |
| Scan a folder or repository without git | `python scripts/zerobluff.py scan . --html studio.html --svg trust_card.svg` |
| Install git `pre-commit` hook, Claude Code Stop hook JSON, or CI workflow | `python scripts/zerobluff.py install-hook --git` / `--claude` / `--ci` |

## Standard Agent Workflow

1. **Run the Trust Gate first**: Execute `python scripts/zerobluff.py check --json-stdout` (or `--base main` for PR review). Read the compact JSON verdict instead of scanning huge diffs manually.
2. **Block on critical bluffs**: Any finding in `ZB001` (deleted/weakened assertions), `ZB002` (tautological/assertion-free test), `ZB006` (undeclared/hallucinated package), or `ZB015` (hardcoded secret) triggers `BLOCKED` (`exit 2` with `--fail-on-block`).
3. **Fix root causes, never symptoms**: Use the generated `fix_prompt` (exact `file:line`, rule ID, and remediation) to restore real assertions, verify dependencies in manifests, replace silent catches/stubs, and re-run `zerobluff check --fail-on-block` until the verdict is `TRUSTED` (`exit 0`).
4. **Ship verifiable proof**: Attach `--pr-comment` Markdown, `--svg` 960x360 PR Trust Card, `--sarif` for GitHub Code Scanning, or `--html` interactive Diff Forensics Studio for human reviewers.

## 4-Pillar Trust Score & Exit Codes

- **Test Honesty (35%)**: `ZB001`--`ZB005` (deleted/weakened assertions, tautological/empty tests, skips, self-mocking, coverage/CI sabotage).
- **Dependency & Path Reality (25%)**: `ZB006`--`ZB008` (undeclared/slopsquatted packages vs `pyproject.toml`/`requirements*.txt`/`package.json`/`go.mod`/`Cargo.toml`, broken relative imports, broken npm script refs).
- **Error & Type Integrity (20%)**: `ZB009`--`ZB012` (silent `except: pass` / empty `catch {}`, type/lint bypass spikes, unfinished stubs/fake datasets, AI chat residue & debug hooks).
- **Code Authenticity & Security (20%)**: `ZB013`--`ZB016` (copy-paste clones & pass-through wrappers, mass comment stripping, hardcoded secrets, `eval`/`shell=True`/`innerHTML`/SQL injection/disabled TLS).
- **Exit codes**: `0` = `TRUSTED` (or `SUSPECT` without `--strict`), `1` = invalid input/repo error, `2` = `BLOCKED` (or `SUSPECT` with `--strict`) when `--fail-on-block` is set.

## Reference Documentation

See `references/rule_catalog.md` for complete trigger criteria, false-positive guardrails, language support details, and inline suppression transparency rules.
